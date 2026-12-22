/**
 * The `user` wallet kind: the user's Privy `canton` embedded wallet in the browser, which the user approves in
 * the app's own dialog for every signature. A `server` wallet is server-only
 * (`@fairmint/canton-privy-sdk/server`); this entry refuses it.
 */

// ---- ledger ----
export type { Cip103Provider } from "./provider/core.js";
export {
  createCantonPrivyProviderAdapter,
  type CantonPrivyProviderAdapterOptions,
  type CantonPrivyAdapterSession,
  type Cip103AdapterProvider,
  type Cip103ProviderAdapter,
  type Cip103ProviderAdapterInfo,
} from "./browser/provider-adapter.js";

// ---- protocol ----

// ---- privy ----
export {
  verifyCantonPrivyOrganizationTicket,
  type VerifyCantonPrivyOrganizationTicketOptions,
  type CantonPrivyOrganizationIntent,
  type CantonPrivyOrganizationTicketCheck,
  type CantonPrivyOrganizationTicketRefusal,
} from "./internal/organization-ticket.js";
export type { CantonHashingScheme } from "./internal/hashing-schemes.js";
export {
  signCantonPrivyOrganizationApproval,
  type SignCantonPrivyOrganizationApprovalOptions,
  type CantonPrivyOrganizationApprovalSignature,
  type CantonPrivyOrganizationIntentRequest,
} from "./browser/organization-approval.js";
export {
  readCantonPrivyOrganizationIntent,
  type ReadCantonPrivyOrganizationIntentOptions,
  type CantonPrivyOrganizationIntentAsRead,
} from "./browser/organization-intent.js";
export type {
  PrivyAuthorizationRequest,
  PrivyAuthorizationJson,
} from "./core/wire-organization.js";
export {
  grantCantonPrivyServerSigner,
  type GrantCantonPrivyServerSignerOptions,
  revokeCantonPrivyServerSigner,
  type RevokeCantonPrivyServerSignerOptions,
  type PrivySignerInput,
} from "./browser/server-signer.js";
export {
  exportCantonPrivyKey,
  type ExportCantonPrivyKeyOptions,
} from "./browser/export.js";
export {
  createCantonPrivyBrowserSigner,
  type CreateCantonPrivyBrowserSignerOptions,
} from "./browser/signer.js";
export type {
  CantonEd25519PayloadRequest,
  CantonExternalSigner,
  CantonPrivyPendingSignature,
  CantonPrivyQuorumSignatureStatus,
  CantonPrivyQuorumSigner,
  CantonPrivySigner,
  CantonPublicKey,
  CantonSignOptions,
  SignPreparedTransactionRequest,
  SignTopologyRequest,
  CantonWalletSdkPrepareOptions,
  CantonWalletSdkPrepareResponse,
  WalletSdkLike,
} from "./internal/external-signer.js";

// ---- developer experience ----
export {
  connectCantonPrivy,
  type ConnectCantonPrivyOptions,
  type CantonPrivyConnection,
  type CantonPrivyServerConfig,
  type CantonPrivyConfigOptions,
  type CantonPrivyListPartiesOptions,
  type CantonPrivyOnboardOptions,
  type CantonPrivyConnectOptions,
} from "./browser/connection.js";
export {
  userWallet,
  personalPrivyUser,
  type CantonPrivyUserWalletOptions,
  type CantonPrivyAppConfirm,
  type PrivyCantonBrowserWallet,
  type PrivyCantonSignRawHashInput,
  type CantonPrivyUserWallet,
  type PrivyLinkedAccountLike,
  type PrivyUserLike,
  createCantonPrivyProvider,
  type CantonPrivyProviderOptions,
  listCantonPrivyParties,
  type ListCantonPrivyPartiesOptions,
  onboardCantonPrivyParty,
  type OnboardCantonPrivyPartyOptions,
} from "./browser/user-wallet.js";
export {
  createCantonPrivyFetchTransport,
  type CantonPrivyFetchTransportOptions,
} from "./browser/transport.js";
export { createCantonPrivySession } from "./browser/session/create.js";
export {
  type CantonPrivyTransportPurpose,
  type CantonPrivyHookState,
  type CantonPrivyLiveProvider,
  type CantonPrivySession,
  type CantonPrivySessionLike,
  type CantonPrivySessionConnectOptions,
  type CantonPrivySessionChoice,
  type CantonPrivySessionContext,
  type CantonPrivySessionErrorPhase,
  type CantonPrivySessionOptions,
  type CantonPrivySessionPartyChoice,
  type CantonPrivySessionPhase,
  type CantonPrivySessionRefusal,
  type CantonPrivySessionResult,
  type CantonPrivySessionSnapshot,
  type CantonPrivySessionStep,
  type CantonPrivyWalletStep,
  type CantonPrivyWriteLatch,
} from "./browser/session/types.js";
export {
  createCantonPrivyConfirmQueue,
  type CantonPrivyConfirmQueueOptions,
  type CantonPrivyConfirmQueue,
  type CantonPrivyConfirmRequest,
} from "./browser/confirm-queue.js";
export {
  createPrivyIdentityTokenReader,
  type PrivyIdentityTokenReaderOptions,
  type PrivyIdentityTokenReader,
} from "./browser/identity-token.js";
export type { CantonPrivyStorageLike } from "./internal/observable.js";
export {
  cantonPrivyCreatePartyBlocker,
  type CantonPrivyCreatePartyBlockerOptions,
  cantonPrivyPartyChoices,
  type CantonPrivyPartyChoicesOptions,
  preferredCantonPrivyParty,
  type PreferredCantonPrivyPartyOptions,
  validateCantonPrivyPartyHint,
  type CantonPrivyPartyChoice,
  type CantonPrivyPartyHintError,
  type CantonPrivyPartyPolicy,
} from "./internal/party-choice.js";
