// ---- H1: ledger ----
export { isCantonPrivyProvider } from "./internal/registry.js";
/** Prepared-operation lifetime: the 5-minute default and the 24-hour ceiling (CIP-0107's end-user CC window). */
export {
  DEFAULT_PREPARED_TTL_MS,
  MAX_PREPARED_TTL_MS,
} from "./internal/lifetime.js";
export { MAX_REASON_LENGTH } from "./internal/reason.js";
export type { Cip103Provider } from "./provider/core.js";
export {
  type CantonSigningPurpose,
  type CantonPrivyPreparedOperation,
  type CantonPrivyOperationReceipt,
  type CantonPrivySignedSubmission,
  RPC_PROTOCOL,
  PROTOCOL_VERSION,
  type CantonPrivyRpcOps,
  type CantonPrivyKnownParty,
  type CantonPrivyPartyList,
  type CantonPrivyTransport,
} from "./core/wire.js";
export {
  type CantonPrivyErrorPhase,
  type CantonPrivyErrorCode,
  type CantonPrivySafeContext,
  CantonPrivyError,
  isCantonPrivyError,
  toSafeCantonPrivyError,
} from "./core/errors.js";
/**
 * Upper bound for an opaque binding token. The backend may carry its own signed state (for example a prepared Canton
 * transaction) in the token, so the bound is generous.
 */
export { MAX_BINDING_TOKEN_LENGTH } from "./internal/schemas.js";
export {
  CIP103_ERROR_CODES,
  isCip103ErrorCode,
  type CantonPrivyErrorCategory,
  CantonProviderError,
  isCantonPrivyUserRejection,
} from "./core/rpc-errors.js";
export type {
  Cip103CommandKind,
  Cip103Command,
  Cip103DisclosedContract,
  Cip103Account,
} from "./core/cip103-types.js";
export {
  type CantonPrivyWalletKind,
  type CantonPrivyPartyResult,
  type CantonPrivyPartyDiscovery,
  CANTON_PRIVY_DEFAULT_PARTY_HINT,
  suggestCantonPrivyPartyHint,
  deriveCantonPrivyPartyId,
} from "./core/party.js";

// ---- H2: protocol ----
export {
  DEFAULT_TOKEN_ACTIONS,
  parseCantonTokenCommand,
  type CantonInstrumentId,
  type CantonTokenAction,
  type CantonTokenCommand,
} from "./internal/token-wallet.js";
export {
  type CantonPrivyApprovalPrompt,
  type CantonPrivySigningIntent,
  type CantonPrivyApprovalDetail,
  type CantonPrivyIntentDescription,
  type CantonKnownContracts,
  type CantonKnownTransferOffer,
  describeCantonPrivySigningIntent,
} from "./core/intent.js";
export { bytesToBase64, base64ToBytes, hexToBytes } from "./core/encoding.js";

// ---- H3: privy ----
export {
  privyCantonPublicKeyToDer,
  privyCantonWalletPublicKeyDer,
  normalizePrivySignatureBytes,
  deriveCantonPrivyStableId,
} from "./core/privy-keys.js";

// ---- H4: dx ----
export {
  CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH,
  cantonPrivyCreatePartyBlocker,
  cantonPrivyPartyChoices,
  preferredCantonPrivyParty,
  validateCantonPrivyPartyHint,
  type CantonPrivyPartyChoice,
  type CantonPrivyPartyHintError,
  type CantonPrivyPartyPolicy,
} from "./internal/party-choice.js";
export { CANTON_PRIVY_SDK_VERSION } from "./core/version.js";
