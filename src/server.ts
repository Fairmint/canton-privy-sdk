/**
 * The app's server: the Canton node that hosts its users' parties. The CIP-0103 backend every provider reaches, the
 * `server` wallet kind (a wallet Privy holds and signs with for the server, under the app's policy), and the
 * identity checks for `user` callers.
 */

// ---- H1: ledger ----
export type { Cip103Provider } from "./provider/core.js";
export {
  type CantonPrivyReplayStore,
  createInMemoryCantonPrivyReplayStore,
} from "./server/backend/replay-store.js";
export type {
  CantonHashingScheme,
  CantonLedgerPort,
  CantonPartyPort,
} from "./server/backend/ports.js";
export {
  type CantonPrivyAuthorizeInput,
  type CantonPrivyRpcResponse,
  type CantonPrivyBackend,
  type CantonPrivyOrganizationAction,
  type CantonPrivyOrganizationOperationKind,
  type CantonPrivyOrganizationActorInput,
  type CantonPrivyOperation,
  type CantonPrivyAccount,
  type CantonPrivyPartyAllocateInput,
  type CantonPrivyPartyAllocatedEvent,
  type CantonPrivyBackendErrorEvent,
  type CantonPrivyBackendOptions,
} from "./server/backend/options.js";
export {
  createCantonPrivyServer,
  type CantonPrivyServer,
  type CantonPrivyServerAllocateInput,
  type CantonPrivyServerCaller,
  type CantonPrivyServerOptions,
  type CantonPrivyServerErrorEvent,
} from "./server/handler.js";
export {
  createInMemoryCantonPrivyRateLimiter,
  type InMemoryCantonPrivyRateLimiterOptions,
  type CantonPrivyRateLimiter,
} from "./server/rate-limit.js";
export {
  cantonPrivyRpcHttpStatus,
  CantonPrivyPartyRefusedError,
} from "./server/backend/errors.js";
export { createCantonPrivyBackend } from "./server/backend/create.js";

// ---- H2: protocol ----
export {
  TOKEN_WALLET_ACTIONS,
  allowChoices,
  type AllowChoicesOptions,
  tokenStandardPolicy,
  type TokenStandardPolicyOptions,
  type CantonCommandCheckInput,
  type CantonRule,
  type CantonLedgerReader,
  type CantonLedgerRead,
  type CantonRuleInput,
  type CantonBurnPolicy,
} from "./internal/rules.js";

// ---- H3: privy ----
export {
  type PrivyLinkedCantonWallet,
  findPrivyIdentityLinkedCantonKey,
  type FindPrivyIdentityLinkedCantonKeyOptions,
  assertPrivyIdentityLinkedCantonKey,
  type AssertPrivyIdentityLinkedCantonKeyOptions,
} from "./server/identity.js";
export type {
  PrivyAuthorizationKeyRef,
  PrivyServerWalletRecord,
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumRecord,
  PrivyKeyQuorumApprovals,
  PrivyIntentStatus,
  PrivyIntentApproval,
  PrivyRawSignIntentRecord,
  PrivyKeyQuorumUpdateIntentRecord,
  PrivyOtherIntentRecord,
  PrivyIntentRecord,
  CantonPrivyServerWalletAdapter,
  PrivyServerWalletPolicyDecision,
  PrivyServerWalletPolicy,
  CantonPrivyServerWalletSpec,
  CantonPrivyServerWalletAuth,
} from "./server/managed/types.js";
export {
  createCantonPrivyProvider,
  type CantonPrivyServerProviderOptions,
} from "./server/managed/provider.js";
export {
  onboardCantonPrivyParty,
  type OnboardCantonPrivyServerPartyOptions,
} from "./server/managed/onboarding.js";
export {
  type CantonPrivyOrganizationWallet,
  createCantonPrivyOrganizationWallet,
  type CantonPrivyOrganizationWalletOptions,
} from "./server/organization/wallet.js";
export type { CantonPrivyOrganizationTicket } from "./server/organization/ticket.js";
export type { CantonPrivyOrganizationStatus } from "./server/organization/status.js";
export {
  type CantonPrivyOrganizationOptions,
  type CantonPrivyOrganizationDraft,
  type CantonPrivyOrganizationTransactionOptions,
  proposeCantonPrivyOrganizationTransaction,
  prepareCantonPrivyOrganizationTransaction,
  openCantonPrivyOrganizationIntent,
  type OpenCantonPrivyOrganizationIntentOptions,
  resumeCantonPrivyOrganizationTransaction,
  type ResumeCantonPrivyOrganizationTransactionOptions,
  approveCantonPrivyOrganizationTransaction,
  type ApproveCantonPrivyOrganizationTransactionOptions,
  type CantonPrivyOrganizationApproval,
  rejectCantonPrivyOrganizationTransaction,
  type RejectCantonPrivyOrganizationTransactionOptions,
} from "./server/organization/transaction.js";
export {
  type CantonPrivyOrganizationPartyTicket,
  type CantonPrivyOrganizationPartyStatus,
  type CantonPrivyOrganizationPartyOptions,
  proposeCantonPrivyOrganizationParty,
  type ProposeCantonPrivyOrganizationPartyOptions,
  resumeCantonPrivyOrganizationParty,
  type ResumeCantonPrivyOrganizationPartyOptions,
  approveCantonPrivyOrganizationParty,
  type ApproveCantonPrivyOrganizationPartyOptions,
  rejectCantonPrivyOrganizationParty,
  type RejectCantonPrivyOrganizationPartyOptions,
} from "./server/organization/party.js";
export {
  type CantonPrivyOrganizationSigners,
  type CantonPrivyOrganizationSignersTicket,
  type CantonPrivyOrganizationSignersStatus,
  type CantonPrivyOrganizationSignersAction,
  type CantonPrivyOrganizationSignersActorInput,
  type CantonPrivyOrganizationSignersOptions,
  proposeCantonPrivyOrganizationSigners,
  type ProposeCantonPrivyOrganizationSignersOptions,
  approveCantonPrivyOrganizationSigners,
  type ApproveCantonPrivyOrganizationSignersOptions,
  resumeCantonPrivyOrganizationSigners,
  type ResumeCantonPrivyOrganizationSignersOptions,
  rejectCantonPrivyOrganizationSigners,
  type RejectCantonPrivyOrganizationSignersOptions,
  recoverCantonPrivyOrganizationSigners,
  type RecoverCantonPrivyOrganizationSignersOptions,
} from "./server/organization/signers.js";
export {
  CNTN_TOKEN_ACTIONS,
  cantonPrivyOrganizationTokenActions,
  type CantonPrivyOrganizationTokenActionsOptions,
  type CantonPrivyOrganizationTokenActionRule,
  type CantonPrivyOrganizationTokenActions,
  type CantonPrivyOrganizationTokenAction,
  type CantonTokenCommandOf,
} from "./server/organization/token-actions.js";

// ---- H4: dx ----
