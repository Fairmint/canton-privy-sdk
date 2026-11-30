// ---- H1: ledger ----
export { isCantonPrivyProvider } from "./internal/registry.js";
/** Prepared-operation lifetime: the 5-minute default and the 24-hour ceiling (CIP-0107's end-user CC window). */
export {
  CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS,
  CANTON_PRIVY_MAX_PREPARED_TTL_MS,
} from "./internal/lifetime.js";
export { CANTON_PRIVY_CIP103_MAX_REASON_LENGTH } from "./internal/reason.js";
export type { CantonPrivyCip103Provider } from "./internal/provider.js";
export {
  type CantonSigningPurpose,
  type CantonPrivyPreparedOperation,
  type CantonPrivyOperationReceipt,
  type CantonPrivySignedSubmission,
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  type CantonPrivyCip103Wire,
  type CantonPrivyKnownParty,
  type CantonPrivyPartyList,
  type CantonPrivyCip103Client,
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
export { CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH } from "./internal/schemas.js";
export {
  CANTON_PRIVY_CIP103_ERROR_CODES,
  isCantonPrivyCip103ErrorCode,
  type CantonPrivyCip103ErrorCategory,
  CantonPrivyCip103Error,
  isCantonPrivyUserRejection,
} from "./core/rpc-errors.js";
export type {
  CantonPrivyCip103CommandKind,
  CantonPrivyCip103Command,
  CantonPrivyCip103DisclosedContract,
  CantonPrivyCip103Account,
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
  CANTON_PRIVY_TOKEN_WALLET_ACTIONS,
  parseCantonPrivyTokenWalletCommand,
  type CantonPrivyInstrumentId,
  type CantonPrivyTokenWalletAction,
  type CantonPrivyTokenWalletCommand,
} from "./internal/token-wallet.js";
export {
  type CantonPrivyApprovalPrompt,
  type CantonPrivySigningIntent,
  type CantonPrivyApprovalDetail,
  type CantonPrivyIntentDescription,
  type CantonPrivyKnownContracts,
  type CantonPrivyKnownTransferOffer,
  describeCantonPrivySigningIntent,
} from "./core/intent.js";
export { bytesToBase64, base64ToBytes, hexToBytes } from "./core/encoding.js";

// ---- H3: privy ----
export {
  privyCantonPublicKeyToBase64,
  privyCantonWalletPublicKeyBase64,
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
