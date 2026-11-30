/**
 * The app's server: the Canton node that hosts its users' parties. The CIP-0103 backend every provider reaches, the
 * `privy-managed` wallet kind (a wallet Privy holds and signs with for the server, under the app's policy), and the
 * identity checks for `user-signed` callers.
 */

// ---- H1: ledger ----
export type { CantonPrivyCip103Provider } from "./internal/provider.js";
export {
  type CantonPrivyReplayStore,
  createInMemoryCantonPrivyReplayStore,
} from "./server/backend/replay-store.js";
export type {
  CantonPrivyCip103HashingScheme,
  CantonPrivyCip103Ledger,
  CantonPrivyPartyLedger,
} from "./server/backend/ports.js";
export {
  type CantonPrivyCip103AuthorizeInput,
  type CantonPrivyCip103Response,
  type CantonPrivyCip103Backend,
  type CantonPrivyOrganizationAction,
  type CantonPrivyOrganizationOperationKind,
  type CantonPrivyOrganizationActorInput,
  CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS,
  CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS,
  type CantonPrivyCip103Op,
  type CantonPrivyCip103ResolvedAccount,
  type CantonPrivyPartyAllocateInput,
  type CantonPrivyPartyAllocatedEvent,
  type CantonPrivyCip103ErrorEvent,
  CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS,
  CANTON_PRIVY_CIP103_CLOCK_SKEW_MS,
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
  type CantonPrivyRateLimiter,
} from "./server/rate-limit.js";
export {
  cantonPrivyCip103HttpStatus,
  CantonPrivyPartyRefusedError,
} from "./server/backend/errors.js";
export { createCantonPrivyCip103Backend } from "./server/backend/create.js";

// ---- H2: protocol ----
export {
  CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES,
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  allowCantonPrivyCip103Choices,
  cantonPrivyTokenWalletPolicy,
  type CantonPrivyCip103CommandCheckInput,
  type CantonPrivyCip103CommandRule,
  type CantonPrivyCip103LedgerReader,
  type CantonPrivyCip103Read,
  type CantonPrivyCip103RuleInput,
  type CantonPrivyBurnPolicy,
} from "./internal/rules.js";

// ---- H3: privy ----
export {
  type PrivyLinkedCantonWallet,
  findPrivyIdentityLinkedCantonKey,
  assertPrivyIdentityLinkedCantonKey,
} from "./server/identity.js";
export type {
  NonEmptyStrings,
  PrivyManagedAuthorizationKeyRef,
  PrivyManagedWalletRecord,
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumRecord,
  PrivyKeyQuorumApprovals,
  PrivyIntentStatus,
  PrivyIntentApproval,
  PrivyRawSignIntentRecord,
  PrivyKeyQuorumUpdateIntentRecord,
  PrivyOtherIntentRecord,
  PrivyIntentRecord,
  PrivyManagedWalletAdapter,
  PrivyManagedPolicyDecision,
  PrivyManagedCantonPolicy,
  CantonPrivyManagedWallet,
  CantonPrivyManagedAuth,
} from "./server/managed/types.js";
export { createCantonPrivyCip103Provider } from "./server/managed/provider.js";
export { onboardCantonPrivyParty } from "./server/managed/onboarding.js";
export {
  type CantonPrivyOrganizationWallet,
  createCantonPrivyOrganizationWallet,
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
  resumeCantonPrivyOrganizationTransaction,
  approveCantonPrivyOrganizationTransaction,
  type CantonPrivyOrganizationApproval,
  rejectCantonPrivyOrganizationTransaction,
} from "./server/organization/transaction.js";
export {
  type CantonPrivyOrganizationPartyTicket,
  type CantonPrivyOrganizationPartyStatus,
  type CantonPrivyOrganizationPartyOptions,
  proposeCantonPrivyOrganizationParty,
  resumeCantonPrivyOrganizationParty,
  approveCantonPrivyOrganizationParty,
  rejectCantonPrivyOrganizationParty,
} from "./server/organization/party.js";
export {
  type CantonPrivyOrganizationSigners,
  type CantonPrivyOrganizationSignersTicket,
  type CantonPrivyOrganizationSignersStatus,
  type CantonPrivyOrganizationSignersAction,
  type CantonPrivyOrganizationSignersActorInput,
  type CantonPrivyOrganizationSignersOptions,
  CANTON_PRIVY_ORGANIZATION_SIGNERS_MAX_TTL_MS,
  proposeCantonPrivyOrganizationSigners,
  approveCantonPrivyOrganizationSigners,
  resumeCantonPrivyOrganizationSigners,
  rejectCantonPrivyOrganizationSigners,
  recoverCantonPrivyOrganizationSigners,
} from "./server/organization/signers.js";
export {
  CANTON_PRIVY_ORGANIZATION_TOKEN_ACTIONS,
  cantonPrivyOrganizationTokenActions,
  type CantonPrivyOrganizationTokenActionRule,
  type CantonPrivyOrganizationTokenActions,
  type CantonPrivyOrganizationTokenAction,
  type CantonPrivyTokenWalletCommandOf,
} from "./server/organization/token-actions.js";

// ---- H4: dx ----
