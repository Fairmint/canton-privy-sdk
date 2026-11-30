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
type CallOptions<TOptions, TCaller> = Omit<
  TOptions,
  "wallet" | "audience" | "backend" | "auth" | "partyId"
> & { readonly caller: CantonPrivyServerWalletAuth<TCaller> };

/** A signers call's options: the operation's own, without the wallet the spec supplies. */
type SignersCallOptions<TOptions> = Omit<TOptions, "wallet">;

/** The options of {@link CantonPrivyOrganization.createWallet}. */
export interface CantonPrivyOrganizationCreateWalletOptions {
  readonly signal?: AbortSignal;
}

/** The options of {@link CantonPrivyOrganization.recoverSigners}. */
export interface CantonPrivyOrganizationRecoverSignersOptions {
  readonly signal?: AbortSignal;
}

/** The options of {@link CantonPrivyOrganization.proposeTransaction}. */
export type CantonPrivyOrganizationProposeTransactionOptions<TCaller> =
  CallOptions<CantonPrivyOrganizationTransactionOptions<TCaller>, TCaller>;

/** The options of {@link CantonPrivyOrganization.prepareTransaction}. */
export type CantonPrivyOrganizationPrepareTransactionOptions<TCaller> =
  CallOptions<CantonPrivyOrganizationTransactionOptions<TCaller>, TCaller>;

/** The options of {@link CantonPrivyOrganization.openIntent}. */
export type CantonPrivyOrganizationOpenIntentOptions<TCaller> = CallOptions<
  OpenCantonPrivyOrganizationIntentOptions<TCaller>,
  TCaller
>;

/** The options of {@link CantonPrivyOrganization.resumeTransaction}. */
export type CantonPrivyOrganizationResumeTransactionOptions<TCaller> =
  CallOptions<
    ResumeCantonPrivyOrganizationTransactionOptions<TCaller>,
    TCaller
  >;

/** The options of {@link CantonPrivyOrganization.approveTransaction}. */
export type CantonPrivyOrganizationApproveTransactionOptions<TCaller> =
  CallOptions<
    ApproveCantonPrivyOrganizationTransactionOptions<TCaller>,
    TCaller
  >;

/** The options of {@link CantonPrivyOrganization.rejectTransaction}. */
export type CantonPrivyOrganizationRejectTransactionOptions<TCaller> =
  CallOptions<
    RejectCantonPrivyOrganizationTransactionOptions<TCaller>,
    TCaller
  >;

/** The options of {@link CantonPrivyOrganization.proposeParty}. */
export type CantonPrivyOrganizationProposePartyOptions<TCaller> = CallOptions<
  ProposeCantonPrivyOrganizationPartyOptions<TCaller>,
  TCaller
>;

/** The options of {@link CantonPrivyOrganization.resumeParty}. */
export type CantonPrivyOrganizationResumePartyOptions<TCaller> = CallOptions<
  ResumeCantonPrivyOrganizationPartyOptions<TCaller>,
  TCaller
>;

/** The options of {@link CantonPrivyOrganization.approveParty}. */
export type CantonPrivyOrganizationApprovePartyOptions<TCaller> = CallOptions<
  ApproveCantonPrivyOrganizationPartyOptions<TCaller>,
  TCaller
>;

/** The options of {@link CantonPrivyOrganization.rejectParty}. */
export type CantonPrivyOrganizationRejectPartyOptions<TCaller> = CallOptions<
  RejectCantonPrivyOrganizationPartyOptions<TCaller>,
  TCaller
>;

/** The options of {@link CantonPrivyOrganization.proposeSigners}. */
export type CantonPrivyOrganizationProposeSignersOptions =
  SignersCallOptions<ProposeCantonPrivyOrganizationSignersOptions>;

/** The options of {@link CantonPrivyOrganization.approveSigners}. */
export type CantonPrivyOrganizationApproveSignersOptions =
  SignersCallOptions<ApproveCantonPrivyOrganizationSignersOptions>;

/** The options of {@link CantonPrivyOrganization.resumeSigners}. */
export type CantonPrivyOrganizationResumeSignersOptions =
  SignersCallOptions<ResumeCantonPrivyOrganizationSignersOptions>;

/** The options of {@link CantonPrivyOrganization.rejectSigners}. */
export type CantonPrivyOrganizationRejectSignersOptions =
  SignersCallOptions<RejectCantonPrivyOrganizationSignersOptions>;

/**
 * An organization bound to its server: its wallet, its party proposal, its transactions and its signers. Each method
 * is the organization operation of the same name, acting in process (the server's `writes` is not asked; its account,
 * organization actor and command policy are).
 */
export interface CantonPrivyOrganization<TCaller> {
  /** Finds or creates the organization's Privy wallet (owned by `wallet.keyQuorum`). No server call, no party. */
  createWallet(
    options?: CantonPrivyOrganizationCreateWalletOptions,
  ): Promise<CantonPrivyOrganizationWallet>;
  proposeTransaction(
    options: CantonPrivyOrganizationProposeTransactionOptions<TCaller>,
  ): Promise<CantonPrivyOrganizationStatus>;
  prepareTransaction(
    options: CantonPrivyOrganizationPrepareTransactionOptions<TCaller>,
  ): Promise<CantonPrivyOrganizationDraft>;
  openIntent(
    options: CantonPrivyOrganizationOpenIntentOptions<TCaller>,
  ): Promise<CantonPrivyOrganizationStatus>;
  resumeTransaction(
    options: CantonPrivyOrganizationResumeTransactionOptions<TCaller>,
  ): Promise<CantonPrivyOrganizationStatus>;
  approveTransaction(
    options: CantonPrivyOrganizationApproveTransactionOptions<TCaller>,
  ): Promise<CantonPrivyOrganizationStatus>;
  rejectTransaction(
    options: CantonPrivyOrganizationRejectTransactionOptions<TCaller>,
  ): Promise<void>;
  proposeParty(
    options: CantonPrivyOrganizationProposePartyOptions<TCaller>,
  ): Promise<CantonPrivyOrganizationPartyStatus>;
  resumeParty(
    options: CantonPrivyOrganizationResumePartyOptions<TCaller>,
  ): Promise<CantonPrivyOrganizationPartyStatus>;
  approveParty(
    options: CantonPrivyOrganizationApprovePartyOptions<TCaller>,
  ): Promise<CantonPrivyOrganizationPartyStatus>;
  rejectParty(
    options: CantonPrivyOrganizationRejectPartyOptions<TCaller>,
  ): Promise<void>;
  proposeSigners(
    options: CantonPrivyOrganizationProposeSignersOptions,
  ): Promise<CantonPrivyOrganizationSignersStatus>;
  approveSigners(
    options: CantonPrivyOrganizationApproveSignersOptions,
  ): Promise<CantonPrivyOrganizationSignersStatus>;
  resumeSigners(
    options: CantonPrivyOrganizationResumeSignersOptions,
  ): Promise<CantonPrivyOrganizationSignersStatus>;
  rejectSigners(
    options: CantonPrivyOrganizationRejectSignersOptions,
  ): Promise<void>;
  recoverSigners(
    options?: CantonPrivyOrganizationRecoverSignersOptions,
  ): Promise<readonly CantonPrivyOrganizationSignersTicket[]>;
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
