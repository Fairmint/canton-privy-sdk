// ---- H1: ledger ----
export { isCantonPrivyProvider } from "./internal/registry.js";
export { DEFAULT_PREPARED_TTL_MS } from "./internal/lifetime.js";
export type { Cip103Provider } from "./provider/core.js";
export {
  type CantonSigningPurpose,
  type CantonPrivyPreparedOperation,
  type CantonPrivyExternalCall,
  type CantonPrivyOperationReceipt,
  type CantonPrivySignedSubmission,
  PROTOCOL_VERSION,
  type CantonPrivyRpcOps,
  type CantonPrivyRpcRequest,
  type CantonPrivyKnownParty,
  type CantonPrivyPartyList,
  type CantonPrivyTransport,
} from "./core/wire.js";
export {
  CANTON_PRIVY_ERROR_PHASES,
  type CantonPrivyErrorPhase,
  CANTON_PRIVY_ERROR_CODES,
  type CantonPrivyErrorCode,
  CANTON_PRIVY_ERROR_CATEGORIES,
  type CantonPrivyErrorCategory,
  CANTON_PRIVY_ERROR_OUTCOMES,
  type CantonPrivyErrorOutcome,
  type CantonPrivySafeContext,
  type CantonPrivyErrorOptions,
  type CantonPrivySafeError,
  CantonPrivyError,
  isCantonPrivyError,
  toSafeCantonPrivyError,
} from "./core/errors.js";
export {
  CIP103_ERROR_CODES,
  isCip103ErrorCode,
  CantonProviderError,
  isCantonPrivyUserRejection,
} from "./core/rpc-errors.js";
export {
  type Cip103CommandKind,
  type Cip103CommandBody,
  type Cip103Command,
  type Cip103DisclosedContract,
  type Cip103Account,
  MAX_COMMANDS_PER_SUBMISSION,
  CIP103_MAX_QUEUED_REQUESTS,
  type Cip103ProviderType,
  type Cip103ConnectResult,
  type Cip103Network,
  type Cip103StatusEvent,
  type Cip103Wallet,
  type Cip103PrepareExecuteParams,
  type Cip103LedgerApiParams,
  type Cip103FailureError,
  type Cip103TxExecutedEvent,
  type Cip103TxChangedEvent,
  type Cip103MessageSignatureEvent,
  type Cip103RpcMethods,
  type Cip103RequestArgs,
  type Cip103ProviderEvents,
} from "./core/cip103-types.js";
export {
  type CantonPrivyWalletKind,
  type CantonPrivyPartyResult,
  type CantonPrivyPartyDiscovery,
  suggestCantonPrivyPartyHint,
  type SuggestCantonPrivyPartyHintOptions,
} from "./core/party.js";

// ---- H2: protocol ----
export {
  CNTN_TOKEN_ACTIONS,
  DEFAULT_TOKEN_ACTIONS,
  type CantonInstrumentId,
  type CantonTokenAction,
  type CantonTokenCommand,
  type CantonTokenCommandOf,
  type CantonTokenActionRequest,
} from "./core/token-actions.js";
export { parseCantonTokenCommand } from "./internal/token-wallet.js";
export {
  buildCntnRegistryCommand,
  type BuildCntnRegistryCommandOptions,
  type CantonRegistryChoiceContext,
  type CntnRegistrySubmission,
} from "./internal/cntn-builders.js";
export {
  type CantonPrivyApprovalPrompt,
  type CantonPrivySigningIntent,
  type CantonPrivyApprovalDetail,
  type CantonPrivyIntentDescription,
  type CantonKnownContracts,
  type CantonKnownTransferOffer,
  type CantonChoiceDescriber,
  describeCantonPrivySigningIntent,
  type DescribeCantonPrivySigningIntentOptions,
} from "./core/intent.js";

// ---- H3: privy ----
export {
  canonicalPrivyUserId,
  privyCantonWalletPublicKeyDer,
  type PrivyCantonWalletPublicKeyDerOptions,
  deriveCantonPrivyStableId,
} from "./core/privy-keys.js";

// ---- H4: dx ----
export { CANTON_PRIVY_SDK_VERSION } from "./core/version.js";
