/**
 * The `user-signed` wallet kind: the user's Privy `canton` embedded wallet in the browser, which the user approves in
 * the app's own dialog for every signature. A `privy-managed` wallet is server-only
 * (`@fairmint/canton-privy-sdk/server`); this entry refuses it.
 */

// ---- H1: ledger ----
export type { CantonPrivyCip103Provider } from "./provider/core.js";

// ---- H2: protocol ----

// ---- H3: privy ----
export {
  verifyCantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationIntent,
  type CantonPrivyOrganizationTicketCheck,
  type CantonPrivyOrganizationTicketRefusal,
} from "./internal/organization-ticket.js";

// ---- H4: dx ----
export {
  type CantonPrivyAppConfirm,
  type PrivyCantonBrowserWallet,
  type PrivyCantonSignRawHashInput,
  isPrivyCantonEmbeddedWallet,
  type CantonPrivyUserSignedWallet,
  type PrivyLinkedAccountLike,
  type PrivyUserLike,
  privyCantonEmbeddedWallets,
  hasLinkedCantonEmbeddedWallet,
  pickPrivyCantonWallet,
  createCantonPrivyUserSignedWallet,
  createCantonPrivyCip103Provider,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
} from "./browser/user-wallet.js";
export { createCantonPrivyFetchClient } from "./browser/transport.js";
export { createCantonPrivySession } from "./browser/session/create.js";
export {
  type CantonPrivyBackendPurpose,
  type CantonPrivyHookState,
  type CantonPrivySession,
  type CantonPrivySessionChoice,
  type CantonPrivySessionContext,
  type CantonPrivySessionErrorPhase,
  type CantonPrivySessionInput,
  type CantonPrivySessionPartyChoice,
  type CantonPrivySessionPhase,
  type CantonPrivySessionRefusal,
  type CantonPrivySessionResult,
  type CantonPrivySessionSnapshot,
  type CantonPrivySessionStep,
  type CantonPrivyWalletOption,
  type CantonPrivyWalletStep,
  type CantonPrivyWriteLatch,
} from "./browser/session/types.js";
export {
  createCantonPrivyConfirmQueue,
  type CantonPrivyConfirmQueue,
  type CantonPrivyConfirmRequest,
} from "./browser/confirm-queue.js";
export {
  createPrivyIdentityTokenReader,
  type PrivyIdentityTokenReader,
} from "./browser/identity-token.js";
export type { StorageLike } from "./internal/observable.js";
