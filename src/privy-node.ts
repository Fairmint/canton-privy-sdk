/**
 * `@fairmint/canton-privy-sdk/privy-node`: a ready-made {@link CantonPrivyServerWalletAdapter} over `@privy-io/node`'s
 * `PrivyClient`, for the `server` wallet kind, single-key and organization (key-quorum) wallets alike, and
 * {@link createPrivyNodeOrganizationQuorum}, which creates an organization's key quorum and the policy it owns. Server
 * only.
 *
 * The app passes its own `PrivyClient`, so this entry imports `@privy-io/node` for its types only: it loads without the
 * package. `@privy-io/node` (>= 0.42.0, the first release with the `canton` chain type) is an optional peer dependency;
 * the root, `/browser` and `/server` entries never import it.
 *
 * The adapter is thin: it maps Privy's wallets and intents onto {@link PrivyServerWalletRecord} and
 * {@link PrivyIntentRecord}, refuses answers it cannot read, and leaves every other check (key, chain, address,
 * external ID, owner key or quorum and its members, additional signers, policy set, intent resource, hash and update) to
 * the core.
 * Its errors never carry Privy's error (whose message echoes the response body), the request headers, the app secret,
 * a member's access token or the authorization key: only `safeContext.privyStatus`.
 */

// ---- H1: ledger ----

// ---- H2: protocol ----

// ---- H3: privy ----
export type { PrivyNodeClient } from "./privy-node/client.js";
export {
  type PrivyNodeServerWalletAdapterOptions,
  createPrivyNodeServerWalletAdapter,
} from "./privy-node/wallet-adapter.js";
export {
  type PrivyNodeOrganizationQuorum,
  createPrivyNodeOrganizationQuorum,
  type PrivyNodeOrganizationQuorumOptions,
} from "./privy-node/organization-quorum.js";
export {
  privyNodeAuthorizationKey,
  type PrivyNodeAuthorizationKeyOptions,
} from "./privy-node/authorization-key.js";

// ---- H4: dx ----
