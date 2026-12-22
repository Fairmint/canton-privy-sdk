/**
 * `@fairmint/canton-privy-sdk/privy-node`: Privy's server API for Canton over `@privy-io/node`'s `PrivyClient`.
 * {@link privyServerWallets} is the server's `privy` option (server and organization wallets, the app's authorization
 * key passed once); {@link verifyPrivyRequest} is a server's `authenticate`; {@link verifyPrivyWebhook} verifies and
 * narrows Privy's webhooks; {@link createPrivyNodeOrganizationQuorum} creates an organization's key quorum and the
 * policy it owns, over {@link createPrivyKeyQuorum} and {@link createPrivyCantonPolicy};
 * {@link pregenerateCantonPrivyUserWallet} and {@link resolvePrivyUserIds} prepare users before they sign in. Server
 * only.
 *
 * The app passes its own `PrivyClient`, so this entry must import `@privy-io/node` (an optional peer, >= 0.42.0) for
 * its types only: it loads without the package.
 *
 * The adapter maps Privy's wallets and intents onto `PrivyServerWalletRecord` and `PrivyIntentRecord`,
 * refuses answers it cannot read, and leaves every other check to the core. Its errors never carry Privy's error (whose
 * message echoes the response body), the request headers, the app secret, a member's access token or the authorization
 * key: only `safeContext.privyStatus`.
 */

export type {
  PrivyNodeAuth,
  PrivyNodeClient,
  PrivyNodeIntents,
  PrivyNodeKeyQuorums,
  PrivyNodePage,
  PrivyNodePolicies,
  PrivyNodeRequestFormatter,
  PrivyNodeRequestOptions,
  PrivyNodeRequestSigner,
  PrivyNodeUsers,
  PrivyNodeUtils,
  PrivyNodeWallets,
  PrivyNodeWebhooks,
} from "./privy-node/client.js";
export {
  classifyPrivyCantonWallet,
  type ClassifyPrivyCantonWalletOptions,
  type PrivyCantonWalletClassification,
  type PrivyCantonWalletNotPersonalReason,
} from "./privy-node/classify.js";
export {
  privyServerWallets,
  type PrivyServerWalletsOptions,
} from "./privy-node/wallet-adapter.js";
export {
  type PrivyNodeOrganizationQuorum,
  createPrivyNodeOrganizationQuorum,
  type PrivyNodeOrganizationQuorumOptions,
} from "./privy-node/organization-quorum.js";
export {
  createPrivyKeyQuorum,
  type CreatePrivyKeyQuorumOptions,
  type PrivyKeyQuorum,
} from "./privy-node/key-quorum.js";
export {
  createPrivyCantonPolicy,
  type CreatePrivyCantonPolicyOptions,
} from "./privy-node/policy.js";
export {
  archivePrivyCantonWallet,
  type ArchivePrivyCantonWalletOptions,
  type ArchivePrivyCantonWalletOwner,
  type PrivyArchivedCantonWallet,
} from "./privy-node/archive.js";
export {
  exportPrivyCantonKey,
  type ExportPrivyCantonKeyOptions,
  PRIVY_KEY_EXPORT_HPKE_SUITE,
  type PrivyCantonKeyExport,
} from "./privy-node/export.js";
export {
  listPrivyCantonWallets,
  type ListPrivyCantonWalletsOptions,
  pregenerateCantonPrivyUserWallet,
  type PregenerateCantonPrivyUserWalletOptions,
  type PrivyCantonWalletSummary,
  type PrivyDelegatedSignerRequest,
  type PrivyUserCantonWallet,
  type PrivyUserReference,
  resolvePrivyUserIds,
  type ResolvePrivyUserIdsOptions,
} from "./privy-node/users.js";
export {
  type CantonPrivyAuthorizationKey,
  privyNodeAuthorizationKey,
  type PrivyNodeAuthorizationKeyOptions,
} from "./privy-node/authorization-key.js";
export {
  type CantonPrivyIntentWebhookType,
  type CantonPrivyWalletWebhookType,
  type CantonPrivyUserWebhookType,
  type CantonPrivyWebhookEvent,
  verifyPrivyWebhook,
  type VerifyPrivyWebhookOptions,
} from "./privy-node/webhooks.js";
export {
  type PrivyVerifiedCaller,
  type PrivyVerifiedCantonWallet,
  type PrivyVerifiedIdentity,
  verifyPrivyRequest,
  type VerifyPrivyRequestOptions,
} from "./privy-node/request.js";

export {
  createPrivyCantonSigner,
  type CantonPrivySignerWallet,
  type CreatePrivyCantonSignerOptions,
} from "./privy-node/signer.js";
export {
  privySigningDriverMethods,
  type PrivyDriverError,
  type PrivyDriverKey,
  type PrivyDriverKeyIdentifier,
  type PrivyDriverSigningStatus,
  type PrivyDriverTransaction,
  type PrivySigningDriverMethods,
  type PrivySigningDriverOptions,
  type PrivySigningDriverPolicy,
} from "./privy-node/signing-driver.js";
export type {
  CantonPrivySignerPolicy,
  CantonPrivySignerPolicyOptions,
} from "./server/managed/signer.js";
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
