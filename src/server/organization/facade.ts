/**
 * `server.organization(spec)`: an organization (a server wallet owned by a Privy key quorum) bound to the server that
 * created it. Every method throws only `CantonPrivyError`.
 */

import { CantonPrivyError } from "../../core/errors.js";
import { withCantonPrivyErrors } from "../../core/rpc-errors.js";
import type { BackendContext } from "../backend/context.js";
import { bindServerWallet, inProcessBackend } from "../managed/facade.js";
import type {
  CantonPrivyServerWalletAuth,
  CantonPrivyServerWalletSpec,
} from "../managed/types.js";
import {
  approveCantonPrivyOrganizationParty,
  type ApproveCantonPrivyOrganizationPartyOptions,
  type CantonPrivyOrganizationPartyStatus,
  proposeCantonPrivyOrganizationParty,
  type ProposeCantonPrivyOrganizationPartyOptions,
  rejectCantonPrivyOrganizationParty,
  type RejectCantonPrivyOrganizationPartyOptions,
  resumeCantonPrivyOrganizationParty,
  type ResumeCantonPrivyOrganizationPartyOptions,
} from "./party.js";
import {
  approveCantonPrivyOrganizationSigners,
  type ApproveCantonPrivyOrganizationSignersOptions,
  type CantonPrivyOrganizationSignersStatus,
  type CantonPrivyOrganizationSignersTicket,
  proposeCantonPrivyOrganizationSigners,
  type ProposeCantonPrivyOrganizationSignersOptions,
  recoverCantonPrivyOrganizationSigners,
  rejectCantonPrivyOrganizationSigners,
  type RejectCantonPrivyOrganizationSignersOptions,
  resumeCantonPrivyOrganizationSigners,
  type ResumeCantonPrivyOrganizationSignersOptions,
} from "./signers.js";
import type { CantonPrivyOrganizationStatus } from "./status.js";
import {
  approveCantonPrivyOrganizationTransaction,
  type ApproveCantonPrivyOrganizationTransactionOptions,
  type CantonPrivyOrganizationDraft,
  type CantonPrivyOrganizationTransactionOptions,
  openCantonPrivyOrganizationIntent,
  type OpenCantonPrivyOrganizationIntentOptions,
  prepareCantonPrivyOrganizationTransaction,
  proposeCantonPrivyOrganizationTransaction,
  rejectCantonPrivyOrganizationTransaction,
  type RejectCantonPrivyOrganizationTransactionOptions,
  resumeCantonPrivyOrganizationTransaction,
  type ResumeCantonPrivyOrganizationTransactionOptions,
} from "./transaction.js";
import {
  type CantonPrivyOrganizationWallet,
  createCantonPrivyOrganizationWallet,
} from "./wallet.js";

/** What `server.organization` takes: the organization's wallet and, once it was allocated, its party. */
export interface CantonPrivyOrganizationSpec {
  /** A `server` wallet with `keyQuorum`: the organization's signers as the app declares them now. */
  readonly wallet: CantonPrivyServerWalletSpec;
  /** The organization's party (its namespace is the wallet key's fingerprint). Transactions need it. */
  readonly partyId?: string;
}

/**
 * An organization call's options: the operation's own, without what the server and the spec supply (the wallet, the
 * audience, the backend and the party), and with `caller`: the member, delegate or job acting now, as the server's
 * policy sees it. Never derive it from request input.
 */
export type CantonPrivyOrganizationCallOptions<TOptions, TCaller> = Omit<
  TOptions,
  "wallet" | "audience" | "backend" | "auth" | "partyId"
> & { readonly caller: CantonPrivyServerWalletAuth<TCaller> };

/** A signers call's options: the operation's own, without the wallet the spec supplies. */
export type CantonPrivyOrganizationSignersCallOptions<TOptions> = Omit<
  TOptions,
  "wallet"
>;

/**
 * An organization bound to its server: its wallet, its party proposal, its transactions and its signers. Each method
 * is the organization operation of the same name, acting in process (the server's `writes` is not asked; its account,
 * organization actor and command policy are).
 */
export interface CantonPrivyOrganization<TCaller> {
  /** Finds or creates the organization's Privy wallet (owned by `wallet.keyQuorum`). No server call, no party. */
  createWallet(options?: {
    readonly signal?: AbortSignal;
  }): Promise<CantonPrivyOrganizationWallet>;
  proposeTransaction(
    options: CantonPrivyOrganizationCallOptions<
      CantonPrivyOrganizationTransactionOptions<TCaller>,
      TCaller
    >,
  ): Promise<CantonPrivyOrganizationStatus>;
  prepareTransaction(
    options: CantonPrivyOrganizationCallOptions<
      CantonPrivyOrganizationTransactionOptions<TCaller>,
      TCaller
    >,
  ): Promise<CantonPrivyOrganizationDraft>;
  openIntent(
    options: CantonPrivyOrganizationCallOptions<
      OpenCantonPrivyOrganizationIntentOptions<TCaller>,
      TCaller
    >,
  ): Promise<CantonPrivyOrganizationStatus>;
  resumeTransaction(
    options: CantonPrivyOrganizationCallOptions<
      ResumeCantonPrivyOrganizationTransactionOptions<TCaller>,
      TCaller
    >,
  ): Promise<CantonPrivyOrganizationStatus>;
  approveTransaction(
    options: CantonPrivyOrganizationCallOptions<
      ApproveCantonPrivyOrganizationTransactionOptions<TCaller>,
      TCaller
    >,
  ): Promise<CantonPrivyOrganizationStatus>;
  rejectTransaction(
    options: CantonPrivyOrganizationCallOptions<
      RejectCantonPrivyOrganizationTransactionOptions<TCaller>,
      TCaller
    >,
  ): Promise<void>;
  proposeParty(
    options: CantonPrivyOrganizationCallOptions<
      ProposeCantonPrivyOrganizationPartyOptions<TCaller>,
      TCaller
    >,
  ): Promise<CantonPrivyOrganizationPartyStatus>;
  resumeParty(
    options: CantonPrivyOrganizationCallOptions<
      ResumeCantonPrivyOrganizationPartyOptions<TCaller>,
      TCaller
    >,
  ): Promise<CantonPrivyOrganizationPartyStatus>;
  approveParty(
    options: CantonPrivyOrganizationCallOptions<
      ApproveCantonPrivyOrganizationPartyOptions<TCaller>,
      TCaller
    >,
  ): Promise<CantonPrivyOrganizationPartyStatus>;
  rejectParty(
    options: CantonPrivyOrganizationCallOptions<
      RejectCantonPrivyOrganizationPartyOptions<TCaller>,
      TCaller
    >,
  ): Promise<void>;
  proposeSigners(
    options: CantonPrivyOrganizationSignersCallOptions<ProposeCantonPrivyOrganizationSignersOptions>,
  ): Promise<CantonPrivyOrganizationSignersStatus>;
  approveSigners(
    options: CantonPrivyOrganizationSignersCallOptions<ApproveCantonPrivyOrganizationSignersOptions>,
  ): Promise<CantonPrivyOrganizationSignersStatus>;
  resumeSigners(
    options: CantonPrivyOrganizationSignersCallOptions<ResumeCantonPrivyOrganizationSignersOptions>,
  ): Promise<CantonPrivyOrganizationSignersStatus>;
  rejectSigners(
    options: CantonPrivyOrganizationSignersCallOptions<RejectCantonPrivyOrganizationSignersOptions>,
  ): Promise<void>;
  recoverSigners(options?: {
    readonly signal?: AbortSignal;
  }): Promise<readonly CantonPrivyOrganizationSignersTicket[]>;
}

/** `server.organization(spec)`: today's organization functions, bound to the server. */
export function createOrganizationFacade<TCaller>(
  context: BackendContext<TCaller>,
  spec: CantonPrivyOrganizationSpec,
): CantonPrivyOrganization<TCaller> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    typeof spec !== "object" ||
    spec === null ||
    Object.keys(spec).some((key) => key !== "wallet" && key !== "partyId")
  ) {
    throw invalid("organization takes { wallet, partyId? }.");
  }
  const wallet = bindServerWallet(context, spec.wallet, "organization");
  const backend = inProcessBackend(context);
  const { audience } = context.options;
  const { partyId } = spec;
  const party = () => {
    if (partyId === undefined) {
      throw invalid("This organization call needs the spec's partyId.");
    }
    return partyId;
  };
  const bound = { wallet, audience, backend };
  const facade: CantonPrivyOrganization<TCaller> = {
    createWallet: (options = {}) =>
      withCantonPrivyErrors(() =>
        createCantonPrivyOrganizationWallet({ ...options, wallet }),
      ),
    proposeTransaction: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        proposeCantonPrivyOrganizationTransaction({
          ...options,
          ...bound,
          partyId: party(),
          auth: caller,
        }),
      ),
    prepareTransaction: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        prepareCantonPrivyOrganizationTransaction({
          ...options,
          ...bound,
          partyId: party(),
          auth: caller,
        }),
      ),
    openIntent: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        openCantonPrivyOrganizationIntent({
          ...options,
          ...bound,
          partyId: party(),
          auth: caller,
        }),
      ),
    resumeTransaction: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        resumeCantonPrivyOrganizationTransaction({
          ...options,
          ...bound,
          partyId: party(),
          auth: caller,
        }),
      ),
    approveTransaction: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        approveCantonPrivyOrganizationTransaction({
          ...options,
          ...bound,
          partyId: party(),
          auth: caller,
        }),
      ),
    rejectTransaction: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        rejectCantonPrivyOrganizationTransaction({
          ...options,
          ...bound,
          partyId: party(),
          auth: caller,
        }),
      ),
    proposeParty: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        proposeCantonPrivyOrganizationParty({
          ...options,
          ...bound,
          auth: caller,
        }),
      ),
    resumeParty: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        resumeCantonPrivyOrganizationParty({
          ...options,
          ...bound,
          auth: caller,
        }),
      ),
    approveParty: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        approveCantonPrivyOrganizationParty({
          ...options,
          ...bound,
          auth: caller,
        }),
      ),
    rejectParty: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        rejectCantonPrivyOrganizationParty({
          ...options,
          ...bound,
          auth: caller,
        }),
      ),
    proposeSigners: (options) =>
      withCantonPrivyErrors(() =>
        proposeCantonPrivyOrganizationSigners({ ...options, wallet }),
      ),
    approveSigners: (options) =>
      withCantonPrivyErrors(() =>
        approveCantonPrivyOrganizationSigners({ ...options, wallet }),
      ),
    resumeSigners: (options) =>
      withCantonPrivyErrors(() =>
        resumeCantonPrivyOrganizationSigners({ ...options, wallet }),
      ),
    rejectSigners: (options) =>
      withCantonPrivyErrors(() =>
        rejectCantonPrivyOrganizationSigners({ ...options, wallet }),
      ),
    recoverSigners: (options = {}) =>
      withCantonPrivyErrors(() =>
        recoverCantonPrivyOrganizationSigners({ ...options, wallet }),
      ),
  };
  return Object.freeze(facade);
}
