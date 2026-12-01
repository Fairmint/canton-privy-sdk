/** CIP-0103 (Canton dApp API) command, disclosed-contract and account types. */

/** One Ledger JSON API v2 command, as CIP-0103 `prepareExecuteAndWait` carries it: exactly one of these keys. */
export type Cip103CommandKind =
  | "CreateCommand"
  | "ExerciseCommand"
  | "CreateAndExerciseCommand"
  | "ExerciseByKeyCommand";

/** One command's body: the Ledger JSON API v2 fields of its kind (template ID, contract ID, choice, arguments). */
export type Cip103CommandBody = Readonly<Record<string, unknown>>;

/**
 * One Ledger JSON API v2 command: exactly one of {@link Cip103CommandKind}'s keys, whose value is the command's body. The
 * runtime check refuses `{}` and an object with two keys as well.
 */
export type Cip103Command =
  | {
      readonly CreateCommand: Cip103CommandBody;
      readonly ExerciseCommand?: never;
      readonly CreateAndExerciseCommand?: never;
      readonly ExerciseByKeyCommand?: never;
    }
  | {
      readonly CreateCommand?: never;
      readonly ExerciseCommand: Cip103CommandBody;
      readonly CreateAndExerciseCommand?: never;
      readonly ExerciseByKeyCommand?: never;
    }
  | {
      readonly CreateCommand?: never;
      readonly ExerciseCommand?: never;
      readonly CreateAndExerciseCommand: Cip103CommandBody;
      readonly ExerciseByKeyCommand?: never;
    }
  | {
      readonly CreateCommand?: never;
      readonly ExerciseCommand?: never;
      readonly CreateAndExerciseCommand?: never;
      readonly ExerciseByKeyCommand: Cip103CommandBody;
    };

/** The most commands one submission carries (a prepare, an organization operation, a signing intent). */
export const MAX_COMMANDS_PER_SUBMISSION = 8;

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
