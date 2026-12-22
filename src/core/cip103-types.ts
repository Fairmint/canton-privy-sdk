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
export const MAX_COMMANDS_PER_SUBMISSION = 32;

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
  /** The contract's template ID, as the ledger or registry answered it. */
  readonly templateId?: string;
  /** The disclosed contract's ID. */
  readonly contractId: string;
  /** The contract's `createdEventBlob`, base64, unchanged from the ledger or registry. */
  readonly createdEventBlob: string;
  /** The synchronizer the contract is assigned to, when known. */
  readonly synchronizerId?: string;
}

/** The account the browser acts as, sent with every backend call. The backend pins every call to it. */
export interface Cip103Account {
  /** The party, `hint::fingerprint` of `publicKeyDer`. */
  readonly partyId: string;
  /** The party's Ed25519 key, base64 (raw or DER); its Canton fingerprint is the party's namespace. */
  readonly publicKeyDer: string;
}

/** How a wallet reaches the user (CIP-0103 `ProviderType`). */
export type Cip103ProviderType = "browser" | "desktop" | "mobile" | "remote";

/** A CIP-0103 connection state (`connect`, `isConnected`, and the `connection` of `status`). */
export interface Cip103ConnectResult {
  /** Whether the wallet is connected to the app. */
  readonly isConnected: boolean;
  /** Why it is not connected, when the wallet says. */
  readonly reason?: string;
  /** Whether the wallet reaches its network. */
  readonly isNetworkConnected: boolean;
  /** Why it does not reach its network, when the wallet says. */
  readonly networkReason?: string;
  /** Where the user connects, for a wallet that needs a visit. The SDK's provider sends none. */
  readonly userUrl?: string;
}

/** The network a wallet is on (`getActiveNetwork`, and the `network` of `status`). */
export interface Cip103Network {
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  /** A Ledger API URL the app may call. The SDK's provider never names one. */
  readonly ledgerApi?: string;
  /** A Ledger API token for the app. The SDK's provider never hands one out. */
  readonly accessToken?: string;
}

/** What `status` answers, and the `statusChanged` event. */
export interface Cip103StatusEvent {
  readonly provider: {
    /** The provider's ID: `privy` for the SDK's. */
    readonly id: string;
    /** The provider's version: the SDK's own. */
    readonly version?: string;
    readonly providerType: Cip103ProviderType;
    readonly url?: string;
    readonly userUrl?: string;
  };
  /** The wallet's connection state. */
  readonly connection: Cip103ConnectResult;
  /** The network the wallet is on. */
  readonly network?: Cip103Network;
  /** A Ledger API session for the app. The SDK's provider never hands one out. */
  readonly session?: { readonly accessToken: string; readonly userId: string };
}

/** One account (CIP-0103 `Wallet`): `getPrimaryAccount`, `listAccounts` and the `accountsChanged` event. */
export interface Cip103Wallet {
  /** Whether it is the account `getPrimaryAccount` answers. */
  readonly primary: boolean;
  /** The account's party ID. */
  readonly partyId: string;
  /** `allocated` once the party exists on the ledger: always, for the SDK's provider. */
  readonly status: "initialized" | "allocated" | "removed";
  /** The party ID's hint, the part before `::`. */
  readonly hint: string;
  /** The party's raw 32-byte Ed25519 key, base64. */
  readonly publicKey: string;
  /** The party's namespace: its key's Canton fingerprint. */
  readonly namespace: string;
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  /** Who signs: `privy` for the SDK's provider. */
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
  /** The submission's command ID. Defaults to a new random one. */
  readonly commandId?: string;
  /** 1 to 32 Ledger API commands, prepared and executed as one transaction. */
  readonly commands: readonly Cip103Command[];
  /** When given, only the wallet's own party. */
  readonly actAs?: readonly string[];
  /** When given, only the wallet's own party. */
  readonly readAs?: readonly string[];
  /** The contracts to disclose with the submission. */
  readonly disclosedContracts?: readonly (Omit<
    Cip103DisclosedContract,
    "contractId"
  > & { readonly contractId?: string })[];
  /** The synchronizer to submit to. Defaults to the disclosed contracts' own, else the server's. */
  readonly synchronizerId?: string;
  /** The vetted package IDs the ledger should prefer. `allowChoices` and `tokenStandardPolicy` refuse any. */
  readonly packageIdSelectionPreference?: readonly string[];
}

/**
 * What `ledgerApi` takes: a Ledger JSON API v2 read, `get` or `post` (any case). `query` may be empty or carry the
 * read's known keys (`limit`, `stream_idle_timeout_ms`); `path` is refused (4200).
 */
export interface Cip103LedgerApiParams {
  /** `get` or `post`, in any case. */
  readonly requestMethod: string;
  /** The Ledger API path, for example `/v2/state/ledger-end`. */
  readonly resource: string;
  /** A `post`'s body, as Ledger API JSON. */
  readonly body?: unknown;
  /** `limit` and `stream_idle_timeout_ms` only. */
  readonly query?: Readonly<Record<string, unknown>>;
  /** Refused: put the values in `resource`. */
  readonly path?: Readonly<Record<string, unknown>>;
}

/** Why a transaction or message signature failed (the CIP-0103 error of the event). */
export interface Cip103FailureError {
  /** The CIP-0103 (or JSON-RPC) numeric code: see {@link CIP103_ERROR_CODES}. */
  readonly code: number;
  /** The error's message, safe to show. */
  readonly message: string;
  /** The error's CIP-0103 `data`, when it has any. */
  readonly data?: unknown;
}

/** A transaction that executed: the `executed` `txChanged` event, and `prepareExecuteAndWait`'s `tx`. */
export interface Cip103TxExecutedEvent {
  readonly status: "executed";
  /** The submission's command ID. */
  readonly commandId: string;
  readonly payload: {
    /** The ledger's update ID. */
    readonly updateId: string;
    /** The completion's ledger offset. */
    readonly completionOffset: number;
  };
}

/** The `txChanged` event: `pending`, then `signed`, then `executed` or `failed`. */
export type Cip103TxChangedEvent =
  | { readonly status: "pending"; readonly commandId: string }
  | {
      readonly status: "signed";
      /** The submission's command ID. */
      readonly commandId: string;
      readonly payload: {
        /** The Ed25519 signature, base64. */
        readonly signature: string;
        /** The signing key's Canton fingerprint. */
        readonly signedBy: string;
        /** The party it signs for. */
        readonly party: string;
      };
    }
  | Cip103TxExecutedEvent
  | {
      readonly status: "failed";
      /** The submission's command ID. */
      readonly commandId: string;
      /** Why it failed. */
      readonly error?: Cip103FailureError;
    };

/** The `messageSignature` event: `pending`, then `signed` or `failed`. */
export type Cip103MessageSignatureEvent =
  | { readonly status: "pending"; readonly messageId: string }
  | {
      readonly status: "signed";
      /** The ID the `pending` event carried. */
      readonly messageId: string;
      /** The Ed25519 signature over the text's UTF-8 bytes, base64. */
      readonly signature: string;
    }
  | {
      readonly status: "failed";
      /** The ID the `pending` event carried. */
      readonly messageId: string;
      /** Why it failed. */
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
  /** The CIP-0103 method, for example `prepareExecuteAndWait`. */
  readonly method: M;
  /** The method's parameters; left out for a method that takes none. */
  readonly params?: Cip103RpcMethods[M]["params"];
}

/** The events a provider emits, each with its one argument. */
export interface Cip103ProviderEvents {
  /** The provider connected or disconnected. */
  readonly statusChanged: Cip103StatusEvent;
  /** The accounts changed; empty after a disconnect. */
  readonly accountsChanged: Cip103Wallet[];
  /** A transaction moved on. */
  readonly txChanged: Cip103TxChangedEvent;
  /** A message signature moved on. */
  readonly messageSignature: Cip103MessageSignatureEvent;
}
