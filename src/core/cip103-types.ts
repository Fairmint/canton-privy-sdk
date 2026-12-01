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
 * How many approval requests (`prepareExecute`, `prepareExecuteAndWait`, `signMessage`) may wait in line behind the
 * one being approved, per provider. One more is refused at once (-32005, `submitted: false`).
 */
export const CIP103_MAX_QUEUED_REQUESTS = 8;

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

/** How a wallet reaches the user (CIP-0103 `ProviderType`). */
export type Cip103ProviderType = "browser" | "desktop" | "mobile" | "remote";

/** A CIP-0103 connection state (`connect`, `isConnected`, and the `connection` of `status`). */
export interface Cip103ConnectResult {
  readonly isConnected: boolean;
  readonly reason?: string;
  readonly isNetworkConnected: boolean;
  readonly networkReason?: string;
  readonly userUrl?: string;
}

/** The network a wallet is on (`getActiveNetwork`, and the `network` of `status`). */
export interface Cip103Network {
  readonly networkId: string;
  readonly ledgerApi?: string;
  readonly accessToken?: string;
}

/** What `status` answers, and the `statusChanged` event. */
export interface Cip103StatusEvent {
  readonly provider: {
    readonly id: string;
    readonly version?: string;
    readonly providerType: Cip103ProviderType;
    readonly url?: string;
    readonly userUrl?: string;
  };
  readonly connection: Cip103ConnectResult;
  readonly network?: Cip103Network;
  readonly session?: { readonly accessToken: string; readonly userId: string };
}

/** One account (CIP-0103 `Wallet`): `getPrimaryAccount`, `listAccounts` and the `accountsChanged` event. */
export interface Cip103Wallet {
  readonly primary: boolean;
  readonly partyId: string;
  readonly status: "initialized" | "allocated" | "removed";
  readonly hint: string;
  /** The party's raw 32-byte Ed25519 key, base64. */
  readonly publicKey: string;
  readonly namespace: string;
  readonly networkId: string;
  readonly signingProviderId: string;
  readonly externalTxId?: string;
  readonly topologyTransactions?: string;
  readonly disabled?: boolean;
  readonly reason?: string;
}

/**
 * What `prepareExecute` and `prepareExecuteAndWait` take: 1 to {@link MAX_COMMANDS_PER_SUBMISSION} commands, acting as
 * the wallet's party only (`actAs` and `readAs`, when given, may name only it). The disclosed contracts are typed as
 * CIP-0103 types them (`contractId` optional), but each needs its `contractId` at run time
 * ({@link Cip103DisclosedContract}): one without it is refused (-32602, `submitted: false`).
 */
export interface Cip103PrepareExecuteParams {
  readonly commandId?: string;
  readonly commands: readonly Cip103Command[];
  readonly actAs?: readonly string[];
  readonly readAs?: readonly string[];
  readonly disclosedContracts?: readonly (Omit<
    Cip103DisclosedContract,
    "contractId"
  > & { readonly contractId?: string })[];
  readonly synchronizerId?: string;
  readonly packageIdSelectionPreference?: readonly string[];
}

/**
 * What `ledgerApi` takes: a Ledger JSON API v2 read, `get` or `post` (any case). `query` may be empty or carry the
 * read's known keys (`limit`, `stream_idle_timeout_ms`); `path` is refused (4200).
 */
export interface Cip103LedgerApiParams {
  readonly requestMethod: string;
  readonly resource: string;
  readonly body?: unknown;
  readonly query?: Readonly<Record<string, unknown>>;
  readonly path?: Readonly<Record<string, unknown>>;
}

/** Why a transaction or message signature failed (the CIP-0103 error of the event). */
export interface Cip103FailureError {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

/** A transaction that executed: the `executed` `txChanged` event, and `prepareExecuteAndWait`'s `tx`. */
export interface Cip103TxExecutedEvent {
  readonly status: "executed";
  readonly commandId: string;
  readonly payload: {
    readonly updateId: string;
    readonly completionOffset: number;
  };
}

/** The `txChanged` event: `pending`, then `signed`, then `executed` or `failed`. */
export type Cip103TxChangedEvent =
  | { readonly status: "pending"; readonly commandId: string }
  | {
      readonly status: "signed";
      readonly commandId: string;
      readonly payload: {
        readonly signature: string;
        readonly signedBy: string;
        readonly party: string;
      };
    }
  | Cip103TxExecutedEvent
  | {
      readonly status: "failed";
      readonly commandId: string;
      readonly error?: Cip103FailureError;
    };

/** The `messageSignature` event: `pending`, then `signed` or `failed`. */
export type Cip103MessageSignatureEvent =
  | { readonly status: "pending"; readonly messageId: string }
  | {
      readonly status: "signed";
      readonly messageId: string;
      readonly signature: string;
    }
  | {
      readonly status: "failed";
      readonly messageId: string;
      readonly error?: Cip103FailureError;
    };

/**
 * The CIP-0103 dApp API methods a provider serves, each with its params and result: the same names and shapes as DA's
 * `RpcTypes` (`@canton-network/core-wallet-dapp-rpc-client`). `params: never` means the method takes none. DA lists
 * three events as methods too (`accountsChanged`, `txChanged`, `messageSignature`): requested, they are refused (4200;
 * their result is `never`), so subscribe with `on`.
 */
export interface Cip103RpcMethods {
  readonly status: {
    readonly params: never;
    readonly result: Cip103StatusEvent;
  };
  readonly connect: {
    readonly params: never;
    readonly result: Cip103ConnectResult;
  };
  readonly disconnect: { readonly params: never; readonly result: null };
  readonly isConnected: {
    readonly params: never;
    readonly result: Cip103ConnectResult;
  };
  readonly getActiveNetwork: {
    readonly params: never;
    readonly result: Cip103Network;
  };
  readonly getPrimaryAccount: {
    readonly params: never;
    readonly result: Cip103Wallet;
  };
  readonly listAccounts: {
    readonly params: never;
    readonly result: Cip103Wallet[];
  };
  /** Starts the transaction and answers `null` at once; the outcome arrives as `txChanged` events. */
  readonly prepareExecute: {
    readonly params: Cip103PrepareExecuteParams;
    readonly result: null;
  };
  readonly prepareExecuteAndWait: {
    readonly params: Cip103PrepareExecuteParams;
    readonly result: { readonly tx: Cip103TxExecutedEvent };
  };
  readonly signMessage: {
    readonly params: { readonly message: string };
    readonly result: { readonly signature: string };
  };
  /** The participant's JSON answer: an object, or a list for the streamed reads (`/v2/updates`, `/v2/state/active-contracts`). */
  readonly ledgerApi: {
    readonly params: Cip103LedgerApiParams;
    readonly result: Readonly<Record<string, unknown>> | readonly unknown[];
  };
  readonly accountsChanged: { readonly params: never; readonly result: never };
  readonly txChanged: { readonly params: never; readonly result: never };
  readonly messageSignature: {
    readonly params: never;
    readonly result: never;
  };
}

/**
 * One request: `{ method, params }`. `params` is optional in the type so the provider stays assignable to DA's
 * `Provider<RpcTypes>`; a method that needs params refuses a request without them (-32602).
 */
export interface Cip103RequestArgs<M extends keyof Cip103RpcMethods> {
  readonly method: M;
  readonly params?: Cip103RpcMethods[M]["params"];
}

/** The events a provider emits, each with its one argument. */
export interface Cip103ProviderEvents {
  readonly statusChanged: Cip103StatusEvent;
  readonly accountsChanged: Cip103Wallet[];
  readonly txChanged: Cip103TxChangedEvent;
  readonly messageSignature: Cip103MessageSignatureEvent;
}
