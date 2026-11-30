/**
 * `createNodeSdkCantonPrivyOrganizationTokenWallet`: an organization (key-quorum) wallet's CNTN token actions through
 * `@fairmint/canton-node-sdk`'s own wallet. Each action is built by node-sdk exactly as for a personal wallet (fresh
 * reads, DA's choice context and disclosed contracts), caught before anything is signed, checked against what was asked,
 * and prepared as an organization proposal: the app never names a template. Server only; re-exported by
 * `@fairmint/canton-privy-sdk/node-sdk`.
 */
import {
  createWallet,
  isWalletSubmitError,
  type Cip103Provider,
  type InstrumentId,
  type WalletOptions,
  type WalletState,
} from "@fairmint/canton-node-sdk/wallets";
import type {
  Cip103Command,
  Cip103DisclosedContract,
} from "../core/cip103-types.js";
import { CantonPrivyError } from "../core/errors.js";
import { describeCantonPrivySigningIntent } from "../core/intent.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
  withCantonPrivyErrors,
} from "../core/rpc-errors.js";
import {
  type CantonInstrumentId,
  type CantonTokenCommand,
  parseCantonTokenCommand,
} from "../internal/token-wallet.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isCip103CommandId,
  isRecord,
  parseCip103Command,
  parseCip103DisclosedContracts,
} from "../internal/cip103.js";
import {
  SPLICE_REQUESTED_AT_MAX_AGE_MS,
  SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS,
} from "../internal/token-wallet.js";
import { serverContextOf } from "../server/backend/create.js";
import {
  type CantonPrivyServer,
  ORGANIZATION_MAX_TTL_MS,
} from "../server/backend/options.js";
import {
  bindServerWallet,
  inProcessBackend,
} from "../server/managed/facade.js";
import { createCantonPrivyProvider } from "../server/managed/provider.js";
import type { CantonPrivyServerWalletSpec } from "../server/managed/types.js";
import type {
  CantonPrivyOrganizationTokenAction,
  CantonPrivyOrganizationTokenActions,
} from "../server/organization/token-actions.js";
import {
  type CantonPrivyOrganizationDraft,
  type CantonPrivyOrganizationOptions,
  prepareCantonPrivyOrganizationTransaction,
} from "../server/organization/transaction.js";

/** The shortest approval window a proposal gets (the organization functions' own minimum). */
const MIN_PROPOSAL_TTL_MS = 60_000;
/** An accepted offer's proposal ends this long before the offer does, so no approval lands on an offer past its deadline. */
const OFFER_DEADLINE_MARGIN_MS = 60_000;
/** node-sdk's default transfer offer window (24 hours), counted from the end of the approval window. */
const DEFAULT_TRANSFER_WINDOW_MS = 24 * 60 * 60_000;
/** node-sdk's default burn request window (7 days), counted from the end of the approval window. */
const DEFAULT_BURN_WINDOW_MS = 7 * 24 * 60 * 60_000;
/**
 * The longest approval window a transfer gets: the backend expires a transfer's operation this long after its
 * `requestedAt` (Splice 0.10.x refuses a transfer whose `requestedAt` is over 24 hours old), and node-sdk stamps
 * `requestedAt` before the window opens.
 */
const TRANSFER_MAX_TTL_MS =
  SPLICE_REQUESTED_AT_MAX_AGE_MS - SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS;

/**
 * The shortest time a transfer or burn request keeps after the members' approval window, for the receiver to accept
 * the offer (or the registrar the burn): an `executeBefore` that leaves less, after at least 1 minute of approval, is
 * refused. The proposal's lifetime is shortened (down to 1 minute) to keep this much.
 */
export const CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS = 60 * 60_000;

/** Each organization token action's fields, beside its `type` (see {@link CantonPrivyOrganizationTokenWalletAction}). */
export interface CantonPrivyOrganizationTokenWalletActionFields {
  readonly "transfer.accept": { readonly transferOfferCid: string };
  readonly "transfer.reject": { readonly transferOfferCid: string };
  /** One of the party's own offers. */
  readonly "transfer.withdraw": { readonly transferOfferCid: string };
  readonly "mintOffer.accept": { readonly mintOfferCid: string };
  readonly "mintOffer.reject": { readonly mintOfferCid: string };
  readonly "preapproval.create": {
    readonly instrumentAdmin: string;
    /** Up to 10 instrument IDs of the admin; empty or left out: every instrument of the admin. */
    readonly instrumentIds?: readonly string[];
  };
  readonly "preapproval.remove": { readonly preapprovalCid: string };
  readonly "burn.cancel": { readonly burnRequestCid: string };
  readonly "burn.request": {
    readonly instrumentId: InstrumentId;
    readonly amount: string;
    /** No personal data (node-sdk's `BURN_REFERENCE_PATTERN`). Defaults to a generated `holder-burn-…` reference. */
    readonly reference?: string;
    /**
     * The registrar's deadline. Defaults to the end of the approval window plus 7 days (node-sdk's window); one that
     * leaves less than {@link CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS} after 1 minute of approval is refused.
     */
    readonly executeBefore?: Date;
  };
  readonly transfer: {
    readonly receiver: string;
    readonly instrumentId: InstrumentId;
    readonly amount: string;
    /** Shown to the receiver as the transfer's reason. */
    readonly memo?: string;
    /** Refuse (node-sdk's `preapproval-required`) unless the registry runs the transfer direct. */
    readonly requirePreapproval?: boolean;
    /**
     * The offer's acceptance deadline. Defaults to the end of the approval window plus 24 hours (node-sdk's window);
     * one that leaves less than {@link CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS} after 1 minute of approval is
     * refused. The approval window itself ends 5 minutes before the transfer's `requestedAt` turns 24 hours old.
     */
    readonly executeBefore?: Date;
  };
}

/**
 * One organization token action, as {@link CantonPrivyOrganizationTokenWallet.propose} takes it: `{ type, ...fields }`
 * for each of the actions `A` (every one by default), for example `{ type: "mintOffer.accept", mintOfferCid }`.
 */
export type CantonPrivyOrganizationTokenWalletAction<
  A extends CantonPrivyOrganizationTokenAction =
    CantonPrivyOrganizationTokenAction,
> = {
  readonly [K in A]: {
    readonly type: K;
  } & CantonPrivyOrganizationTokenWalletActionFields[K];
}[A];

/** What a proposal shows its members: the describer's prompt, and the facts an app's own view needs. */
export interface CantonPrivyOrganizationProposalSummary {
  readonly title: string;
  readonly description: string;
  /** The description's facts as `[label, value]` pairs (`describeCantonPrivySigningIntent`). */
  readonly lines: readonly (readonly [label: string, value: string])[];
  /** The contract the action consumes (an offer, a burn request, a preapproval). */
  readonly contractId?: string;
  readonly amount?: string;
  readonly instrumentId?: CantonInstrumentId;
  readonly sender?: string;
  readonly receiver?: string;
  /** The offer's, transfer's or burn request's deadline. */
  readonly executeBefore?: string;
  readonly reference?: string;
  readonly memo?: string;
  /** A preapproval's instrument admin and instruments (empty: every instrument of the admin). */
  readonly instrumentAdmin?: string;
  readonly instrumentIds?: readonly string[];
  /** How the registry runs a transfer, as planned (`offer`, `direct` or `self`). */
  readonly transferKind?: "offer" | "direct" | "self";
}

/** A prepared organization proposal: the draft to persist, the command it carries, its locks and its summary. */
export interface CantonPrivyOrganizationProposal {
  /** Store it, then open its intent with `openCantonPrivyOrganizationIntent`. */
  readonly draft: CantonPrivyOrganizationDraft;
  /** The prepared command, read back (`parseCantonTokenCommand`). */
  readonly command: CantonTokenCommand;
  /**
   * What the proposal consumes, so the app can refuse a second proposal over the same thing (one row per key, unique
   * per organization, taken before the intent is opened): `contract:<cid>` for the offer, burn request or preapproval
   * an action consumes (so accepting and rejecting one offer collide), `holding:<cid>` for each holding a transfer or
   * burn spends, `preapproval:<instrumentAdmin>` for a preapproval create. Sorted, without duplicates.
   */
  readonly locks: readonly string[];
  readonly summary: CantonPrivyOrganizationProposalSummary;
}

/** {@link createNodeSdkCantonPrivyOrganizationTokenWallet}'s answer. */
export interface CantonPrivyOrganizationTokenWallet<
  A extends CantonPrivyOrganizationTokenAction,
> {
  readonly partyId: string;
  /** The declared actions. */
  readonly actions: readonly A[];
  /** node-sdk's wallet state of the organization's party (offers, mint offers, holdings, ...), read as the party. */
  loadState(options?: { readonly signal?: AbortSignal }): Promise<WalletState>;
  /**
   * Builds the action with node-sdk and prepares it as an organization proposal (backend `prepare`, the command policy
   * and the wallet's policy), with no Privy write: no intent exists until the draft is opened.
   */
  propose(
    action: CantonPrivyOrganizationTokenWalletAction<A>,
    options?: { readonly signal?: AbortSignal },
  ): Promise<CantonPrivyOrganizationProposal>;
}

/** What {@link createNodeSdkCantonPrivyOrganizationTokenWallet} takes. */
export type CantonPrivyNodeSdkOrganizationTokenWalletOptions<
  A extends CantonPrivyOrganizationTokenAction,
  TAuth,
> = Omit<
  CantonPrivyOrganizationOptions<TAuth>,
  "signal" | "wallet" | "audience" | "backend"
> & {
  /** The server the proposals are prepared on (its audience, network and `privy` adapter). */
  readonly server: CantonPrivyServer<TAuth>;
  /** The organization's wallet, with `keyQuorum`. */
  readonly wallet: CantonPrivyServerWalletSpec;
  /** The declared actions (`cantonPrivyOrganizationTokenActions`): the only ones `propose` takes. */
  readonly actions: CantonPrivyOrganizationTokenActions<A>;
  /** The DA network the participant is on. */
  readonly network: WalletOptions["network"];
  /**
   * The longest approval window a proposal asks for: from 1 minute to 24 hours, 24 hours by default. Keep it at most
   * the backend's `organization.maxTtlMs`. An offer's own deadline and a transfer's or burn's settlement window shorten
   * it (see `propose`).
   */
  readonly maxTtlMs?: number;
  /** node-sdk's DA registry options (a proxy `baseUrl`, `fetch`, `trustedProviders`, `timeoutMs`). */
  readonly registry?: WalletOptions["registry"];
  /** node-sdk's Canton Coin options (`false`: no Canton Coin is read). */
  readonly cantonCoin?: WalletOptions["cantonCoin"];
};

/** What node-sdk asked the wallet to submit, once, checked. */
interface Captured {
  readonly commandId: string;
  readonly command: Cip103Command;
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
}

/**
 * An organization's CNTN token wallet over `@fairmint/canton-node-sdk`'s `createWallet`: `propose(action)` runs the
 * node-sdk action (`mintOffer.accept`, `transfer.accept`, `preapproval.create`, `transfer`, `burn.request`,
 * ...) against the organization's party, catches its one submission before anything is signed, checks it is exactly
 * the action asked for (the contract, the party, the receiver, amount, instrument and deadline), and prepares it as an
 * organization proposal. Server only.
 *
 * Only the declared actions (`actions`) are taken, checked at runtime too (`INVALID_SIGNING_REQUEST`). The wallet is
 * checked against Privy first (`WALLET_OWNERSHIP_MISMATCH`, ...), as `createCantonPrivyProvider` checks it.
 *
 * Lifetimes (the approval window, `ttlMs` of the prepared operation):
 *
 * - Accepting a transfer or mint offer: `maxTtlMs`, but ending a minute before the offer's `executeBefore`; less than a
 *   minute left is `SIGNING_REQUEST_EXPIRED`, an expired offer `STATE_CONFLICT`.
 * - A transfer or burn request: `maxTtlMs`, shortened so the offer (or the burn request) keeps
 *   {@link CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS} after the window; `executeBefore` defaults to the window's end
 *   plus node-sdk's own default (24 hours for a transfer, 7 days for a burn), and one that leaves less than the minimum
 *   after a minute of approval is `INVALID_SIGNING_REQUEST`. A transfer's window also ends 5 minutes before its
 *   `requestedAt` (node-sdk's, now - 60 s) turns 24 hours old, the backend's own expiry for a transfer (Splice 0.10.x
 *   refuses an older `requestedAt`); one that leaves less than a minute of approval is `SIGNING_REQUEST_EXPIRED`.
 * - Everything else: `maxTtlMs`.
 *
 * A contract the action names that is not in the party's state is `STATE_CONFLICT`. node-sdk's own refusals
 * (`WalletError` `not-found`, `already-exists`, `kind-changed`, `insufficient-balance`, ...) and the registry's errors
 * pass through unchanged; a submission node-sdk built that is not exactly the action asked for is
 * `INVALID_SIGNING_REQUEST`, and nothing is prepared.
 */
export async function createNodeSdkCantonPrivyOrganizationTokenWallet<
  const A extends CantonPrivyOrganizationTokenAction,
  TAuth,
>(
  options: CantonPrivyNodeSdkOrganizationTokenWalletOptions<A, TAuth>,
): Promise<CantonPrivyOrganizationTokenWallet<A>> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(options as unknown)) {
    throw invalid(
      "createNodeSdkCantonPrivyOrganizationTokenWallet takes options.",
    );
  }
  const declared: unknown = isRecord(options.actions as unknown)
    ? options.actions.actions
    : undefined;
  if (
    !Array.isArray(declared) ||
    declared.length === 0 ||
    !declared.every((action) => typeof action === "string")
  ) {
    throw invalid(
      "actions must be the organization's declared actions (cantonPrivyOrganizationTokenActions).",
    );
  }
  const actions = Object.freeze([...(declared as A[])]);
  const maxTtlMs = options.maxTtlMs ?? ORGANIZATION_MAX_TTL_MS;
  if (
    !Number.isSafeInteger(maxTtlMs) ||
    maxTtlMs < MIN_PROPOSAL_TTL_MS ||
    maxTtlMs > ORGANIZATION_MAX_TTL_MS
  ) {
    throw invalid("maxTtlMs must be an integer from 1 minute to 24 hours.");
  }
  if (
    !isRecord(options.wallet as unknown) ||
    options.wallet.keyQuorum === undefined
  ) {
    throw invalid("An organization wallet needs a wallet with keyQuorum.");
  }
  if (options.network !== "devnet" && options.network !== "mainnet") {
    throw invalid("network must be devnet or mainnet.");
  }
  const now = options.now ?? Date.now;
  const { partyId, network } = options;
  const server = serverContextOf(options.server);
  const organizationWallet = bindServerWallet(server, options.wallet, "wallet");
  const backend = inProcessBackend(server);
  const { audience, networkId } = server.options;
  // Checks the wallet against Privy now; reads go through it as the party. It never signs here: every submission is
  // caught by the capturing provider below.
  const managed = await createCantonPrivyProvider({
    wallet: organizationWallet,
    audience,
    partyId,
    networkId,
    backend,
    auth: options.auth,
    ...(options.now !== undefined ? { now: options.now } : {}),
  });
  const walletOptions = {
    network,
    ...(options.registry !== undefined ? { registry: options.registry } : {}),
    ...(options.cantonCoin !== undefined
      ? { cantonCoin: options.cantonCoin }
      : {}),
  };
  const reader = createWallet({
    provider: readOnlyProvider(managed),
    partyId,
    ...walletOptions,
  });

  async function propose(
    action: CantonPrivyOrganizationTokenWalletAction<A>,
    callOptions: { readonly signal?: AbortSignal } = {},
  ): Promise<CantonPrivyOrganizationProposal> {
    const request = readAction(action, actions);
    const { signal } = callOptions;
    const call = signal ? { signal } : {};
    // One node-sdk wallet per proposal: its one submission is this proposal's, and its write lock is never shared.
    const capture = createCapturingProvider(managed, partyId);
    const wallet = createWallet({
      provider: capture.provider,
      partyId,
      ...walletOptions,
    });
    const state = await wallet.loadState(call);
    const at = now();
    let ttlMs = maxTtlMs;
    let executeBefore: Date | undefined;
    let facts: Omit<
      CantonPrivyOrganizationProposalSummary,
      "title" | "description" | "lines"
    > = {};
    let transferKind: "offer" | "direct" | "self" | undefined;
    const run = async (): Promise<unknown> => {
      switch (request.type) {
        case "mintOffer.accept":
        case "mintOffer.reject": {
          const offer = target(
            state.mintOffers,
            request.mintOfferCid,
            "mint offer",
          );
          facts = {
            contractId: offer.contractId,
            amount: offer.amount,
            instrumentId: instrumentOf(offer.instrumentId),
            executeBefore: offer.executeBefore,
            ...(offer.reference.length > 0
              ? { reference: offer.reference }
              : {}),
            ...(typeof offer.memo === "string" && offer.memo.length > 0
              ? { memo: offer.memo }
              : {}),
          };
          if (request.type === "mintOffer.accept") {
            ttlMs = offerTtl(offer.executeBefore, at, maxTtlMs, "mint offer");
            return wallet.acceptMintOffer(request.mintOfferCid, call);
          }
          return wallet.rejectMintOffer(request.mintOfferCid, call);
        }
        case "transfer.accept":
        case "transfer.reject":
        case "transfer.withdraw": {
          const withdraw = request.type === "transfer.withdraw";
          const offer = target(
            withdraw
              ? state.transferOffers.outgoing
              : state.transferOffers.incoming,
            request.transferOfferCid,
            withdraw ? "outgoing transfer offer" : "incoming transfer offer",
          );
          facts = {
            contractId: offer.contractId,
            amount: offer.amount,
            instrumentId: instrumentOf(offer.instrumentId),
            sender: offer.sender,
            receiver: offer.receiver,
            executeBefore: offer.executeBefore,
            ...(offer.memo !== null && offer.memo.length > 0
              ? { memo: offer.memo }
              : {}),
          };
          if (request.type === "transfer.accept") {
            if (offer.expired === true) {
              throw expiredTarget("transfer offer");
            }
            ttlMs = offerTtl(
              offer.executeBefore,
              at,
              maxTtlMs,
              "transfer offer",
            );
            return wallet.acceptTransferOffer(request.transferOfferCid, call);
          }
          return withdraw
            ? wallet.withdrawTransferOffer(request.transferOfferCid, call)
            : wallet.rejectTransferOffer(request.transferOfferCid, call);
        }
        case "burn.cancel": {
          const burn = target(
            state.burnRequests,
            request.burnRequestCid,
            "burn request",
          );
          facts = {
            contractId: burn.contractId,
            amount: burn.amount,
            instrumentId: instrumentOf(burn.instrumentId),
            executeBefore: burn.executeBefore,
            reference: burn.reference,
          };
          return wallet.cancelBurnRequest(request.burnRequestCid, call);
        }
        case "preapproval.remove": {
          const preapproval = target(
            state.transferPreapprovals,
            request.preapprovalCid,
            "transfer preapproval",
          );
          facts = {
            contractId: preapproval.contractId,
            instrumentAdmin: preapproval.instrumentAdmin,
            instrumentIds: Object.freeze([...preapproval.instrumentIds]),
          };
          return wallet.removeTransferPreapproval(request.preapprovalCid, call);
        }
        case "preapproval.create":
          facts = {
            instrumentAdmin: request.instrumentAdmin,
            instrumentIds: Object.freeze([...request.instrumentIds]),
          };
          return wallet.createTransferPreapproval(
            {
              instrumentAdmin: request.instrumentAdmin,
              instrumentIds: request.instrumentIds,
            },
            call,
          );
        case "transfer": {
          ({ ttlMs, executeBefore } = settlementWindow(
            request.executeBefore,
            at,
            Math.min(maxTtlMs, TRANSFER_MAX_TTL_MS),
            DEFAULT_TRANSFER_WINDOW_MS,
          ));
          const plan = await wallet.planTransfer(
            {
              receiver: request.receiver,
              instrumentId: request.instrumentId,
              amount: request.amount,
              ...(request.memo !== undefined ? { memo: request.memo } : {}),
              ...(request.requirePreapproval
                ? { requirePreapproval: true }
                : {}),
              executeBefore,
            },
            call,
          );
          transferKind = plan.kind;
          return plan.submit(call);
        }
        case "burn.request":
          ({ ttlMs, executeBefore } = settlementWindow(
            request.executeBefore,
            at,
            maxTtlMs,
            DEFAULT_BURN_WINDOW_MS,
          ));
          return wallet.requestBurn(
            {
              instrumentId: request.instrumentId,
              amount: request.amount,
              ...(request.reference !== undefined
                ? { reference: request.reference }
                : {}),
              executeBefore,
            },
            call,
          );
      }
    };
    let resolved = false;
    try {
      await run();
      resolved = true;
    } catch (error) {
      const captured = capture.captured();
      // The capture counts only for node-sdk's own wrapping of it: a submission error naming the captured command.
      if (
        captured === null ||
        !isWalletSubmitError(error) ||
        error.commandId !== captured.commandId
      ) {
        if (capture.refused() !== null) {
          throw invalid(
            `node-sdk built a submission the organization cannot propose (${String(capture.refused())}); nothing was prepared.`,
          );
        }
        throw error;
      }
    }
    const captured = capture.captured();
    if (resolved || captured === null) {
      throw invalid(
        "node-sdk did not build exactly one submission for the action; nothing was prepared.",
      );
    }
    const command = parseCantonTokenCommand(captured.command);
    if (
      command === null ||
      !bindingMatches(command, request, partyId, executeBefore)
    ) {
      throw invalid(
        "node-sdk built a command that is not the action asked for; nothing was prepared.",
      );
    }
    if (command.action === "transfer") {
      ttlMs = transferTtl(command.requestedAt, at, ttlMs);
    }
    const draft = await prepareCantonPrivyOrganizationTransaction({
      wallet: organizationWallet,
      audience,
      partyId,
      backend,
      auth: options.auth,
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...call,
      ttlMs,
      command: captured.command,
      commandId: captured.commandId,
      disclosedContracts: captured.disclosedContracts,
    });
    const { bindingToken: _bindingToken, ...shown } = draft.prepared;
    const description = describeCantonPrivySigningIntent(
      {
        kind: "transaction",
        partyId,
        commandId: captured.commandId,
        command: captured.command,
        disclosedContracts: captured.disclosedContracts,
        prepared: shown,
      },
      { knownContracts: state },
    );
    return Object.freeze({
      draft,
      command,
      locks: locksOf(command),
      summary: Object.freeze({
        title: description.title,
        description: description.description,
        lines: description.lines,
        ...facts,
        ...commandFacts(command, partyId),
        ...(transferKind !== undefined ? { transferKind } : {}),
      }),
    });
  }

  return Object.freeze({
    partyId,
    actions,
    loadState: (callOptions: { readonly signal?: AbortSignal } = {}) =>
      reader.loadState(
        callOptions.signal ? { signal: callOptions.signal } : {},
      ),
    // Every SDK call but a provider's request throws only CantonPrivyError.
    propose: (
      action: CantonPrivyOrganizationTokenWalletAction<A>,
      callOptions?: { readonly signal?: AbortSignal },
    ) => withCantonPrivyErrors(() => propose(action, callOptions)),
  });
}

/** A checked action, with its defaults filled in. */
export type ReadAction =
  | {
      readonly type:
        "transfer.accept" | "transfer.reject" | "transfer.withdraw";
      readonly transferOfferCid: string;
    }
  | {
      readonly type: "mintOffer.accept" | "mintOffer.reject";
      readonly mintOfferCid: string;
    }
  | {
      readonly type: "preapproval.create";
      readonly instrumentAdmin: string;
      readonly instrumentIds: readonly string[];
    }
  | {
      readonly type: "preapproval.remove";
      readonly preapprovalCid: string;
    }
  | { readonly type: "burn.cancel"; readonly burnRequestCid: string }
  | {
      readonly type: "burn.request";
      readonly instrumentId: CantonInstrumentId;
      readonly amount: string;
      readonly reference?: string;
      readonly executeBefore?: Date;
    }
  | {
      readonly type: "transfer";
      readonly receiver: string;
      readonly instrumentId: CantonInstrumentId;
      readonly amount: string;
      readonly memo?: string;
      readonly requirePreapproval: boolean;
      readonly executeBefore?: Date;
    };

/** Checks an action's shape and that it is declared: `INVALID_SIGNING_REQUEST` otherwise, before anything is read. */
function readAction(value: unknown, declared: readonly string[]): ReadAction {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!isRecord(value) || typeof value["type"] !== "string") {
    throw invalid("The action must be an object with a type.");
  }
  const type = value["type"];
  if (!declared.includes(type)) {
    throw invalid(`${type} is not one of the organization's actions.`);
  }
  const only = (...keys: string[]) => {
    if (!hasOnlyKeys(value, ["type", ...keys])) {
      throw invalid(`${type} takes ${keys.join(", ")}.`);
    }
  };
  const identifier = (key: string): string => {
    const field = value[key];
    if (!isBoundedIdentifier(field)) throw invalid(`${key} is invalid.`);
    return field;
  };
  const optionalText = (key: string): string | undefined => {
    const field = value[key];
    if (field === undefined) return undefined;
    if (typeof field !== "string") throw invalid(`${key} must be a string.`);
    return field;
  };
  const date = (key: string): Date | undefined => {
    const field = value[key];
    if (field === undefined) return undefined;
    if (
      Object.prototype.toString.call(field) !== "[object Date]" ||
      !Number.isFinite((field as Date).getTime())
    ) {
      throw invalid(`${key} must be a valid Date.`);
    }
    return new Date((field as Date).getTime());
  };
  const instrument = (): CantonInstrumentId => {
    const field = value["instrumentId"];
    if (
      !isRecord(field) ||
      !hasOnlyKeys(field, ["admin", "id"]) ||
      !isBoundedIdentifier(field["admin"]) ||
      !isBoundedIdentifier(field["id"])
    ) {
      throw invalid("instrumentId must be { admin, id }.");
    }
    return Object.freeze({ admin: field["admin"], id: field["id"] });
  };
  const amount = (): string => {
    const field = value["amount"];
    if (typeof field !== "string" || decimalUnits(field) === null) {
      throw invalid(
        "amount must be a positive decimal with at most 10 places.",
      );
    }
    return field;
  };
  switch (type) {
    case "transfer.accept":
    case "transfer.reject":
    case "transfer.withdraw":
      only("transferOfferCid");
      return { type, transferOfferCid: identifier("transferOfferCid") };
    case "mintOffer.accept":
    case "mintOffer.reject":
      only("mintOfferCid");
      return { type, mintOfferCid: identifier("mintOfferCid") };
    case "preapproval.remove":
      only("preapprovalCid");
      return { type, preapprovalCid: identifier("preapprovalCid") };
    case "burn.cancel":
      only("burnRequestCid");
      return { type, burnRequestCid: identifier("burnRequestCid") };
    case "preapproval.create": {
      only("instrumentAdmin", "instrumentIds");
      const ids = value["instrumentIds"] ?? [];
      if (
        !Array.isArray(ids) ||
        ids.length > 10 ||
        !ids.every(isBoundedIdentifier) ||
        new Set(ids).size !== ids.length
      ) {
        throw invalid(
          "instrumentIds must be up to 10 distinct instrument IDs.",
        );
      }
      return {
        type,
        instrumentAdmin: identifier("instrumentAdmin"),
        instrumentIds: Object.freeze([...(ids as string[])]),
      };
    }
    case "burn.request": {
      only("instrumentId", "amount", "reference", "executeBefore");
      const reference = optionalText("reference");
      const executeBefore = date("executeBefore");
      return {
        type,
        instrumentId: instrument(),
        amount: amount(),
        ...(reference !== undefined ? { reference } : {}),
        ...(executeBefore !== undefined ? { executeBefore } : {}),
      };
    }
    case "transfer": {
      only(
        "receiver",
        "instrumentId",
        "amount",
        "memo",
        "requirePreapproval",
        "executeBefore",
      );
      const memo = optionalText("memo");
      const requirePreapproval = value["requirePreapproval"];
      if (
        requirePreapproval !== undefined &&
        typeof requirePreapproval !== "boolean"
      ) {
        throw invalid("requirePreapproval must be a boolean.");
      }
      const executeBefore = date("executeBefore");
      return {
        type,
        receiver: identifier("receiver"),
        instrumentId: instrument(),
        amount: amount(),
        // node-sdk drops an empty memo.
        ...(memo !== undefined && memo.length > 0 ? { memo } : {}),
        requirePreapproval: requirePreapproval === true,
        ...(executeBefore !== undefined ? { executeBefore } : {}),
      };
    }
    default:
      throw invalid(`${type} is not an organization token action.`);
  }
}

/** A contract the action names, from the party's state: `STATE_CONFLICT` when it is not there. */
function target<T extends { readonly contractId: string }>(
  listed: readonly T[],
  contractId: string,
  what: string,
): T {
  const found = listed.find((item) => item.contractId === contractId);
  if (found === undefined) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      `That ${what} is not among the organization's active contracts.`,
    );
  }
  return found;
}

function expiredTarget(what: string): CantonPrivyError {
  return new CantonPrivyError(
    "STATE_CONFLICT",
    "state",
    `That ${what} has expired, so it can no longer be accepted.`,
  );
}

/**
 * An accept's approval window: `maxTtlMs`, ending a minute before the offer's deadline. An expired offer is
 * `STATE_CONFLICT`; less than a minute of approval left is `SIGNING_REQUEST_EXPIRED`.
 */
function offerTtl(
  executeBefore: string,
  at: number,
  maxTtlMs: number,
  what: string,
): number {
  const deadline = Date.parse(executeBefore);
  if (!Number.isFinite(deadline) || deadline <= at) throw expiredTarget(what);
  const left = deadline - OFFER_DEADLINE_MARGIN_MS - at;
  if (left < MIN_PROPOSAL_TTL_MS) {
    throw new CantonPrivyError(
      "SIGNING_REQUEST_EXPIRED",
      "state",
      `That ${what} expires too soon for the members to approve accepting it.`,
    );
  }
  return Math.min(maxTtlMs, Math.floor(left));
}

/**
 * A transfer's or burn's approval window and deadline: the deadline defaults to the window's end plus `defaultWindowMs`;
 * a given one shortens the window so {@link CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS} stays after it, and one that
 * cannot keep it after a minute of approval is `INVALID_SIGNING_REQUEST`.
 */
function settlementWindow(
  given: Date | undefined,
  at: number,
  maxTtlMs: number,
  defaultWindowMs: number,
): { readonly ttlMs: number; readonly executeBefore: Date } {
  if (given === undefined) {
    return {
      ttlMs: maxTtlMs,
      executeBefore: new Date(at + maxTtlMs + defaultWindowMs),
    };
  }
  const left =
    given.getTime() - at - CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS;
  if (left < MIN_PROPOSAL_TTL_MS) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "executeBefore leaves too little time for the members to approve and then to settle (at least a minute, then an hour).",
    );
  }
  return { ttlMs: Math.min(maxTtlMs, Math.floor(left)), executeBefore: given };
}

/**
 * A transfer's approval window: at most `ttlMs`, ending {@link SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS} before the
 * transfer's `requestedAt` turns {@link SPLICE_REQUESTED_AT_MAX_AGE_MS} old, as the backend expires it. Less than a
 * minute of approval left is `SIGNING_REQUEST_EXPIRED`.
 */
function transferTtl(requestedAt: string, at: number, ttlMs: number): number {
  const left = Date.parse(requestedAt) + TRANSFER_MAX_TTL_MS - at;
  if (!Number.isFinite(left) || left < MIN_PROPOSAL_TTL_MS) {
    throw new CantonPrivyError(
      "SIGNING_REQUEST_EXPIRED",
      "state",
      "The transfer's requestedAt is too old for the members to approve it before Splice's 24-hour limit.",
    );
  }
  return Math.min(ttlMs, Math.floor(left));
}

/**
 * The captured command is exactly the action asked for: the same contract, party, receiver, amount and deadline.
 * Exported for the tests only.
 */
export function bindingMatches(
  command: CantonTokenCommand,
  request: ReadAction,
  partyId: string,
  executeBefore: Date | undefined,
): boolean {
  if (command.action !== request.type) return false;
  const sameDeadline = (iso: string) =>
    executeBefore !== undefined && Date.parse(iso) === executeBefore.getTime();
  switch (request.type) {
    case "transfer.accept":
    case "transfer.reject":
    case "transfer.withdraw":
      return (
        "contractId" in command &&
        command.contractId === request.transferOfferCid
      );
    case "mintOffer.accept":
    case "mintOffer.reject":
      return (
        "contractId" in command && command.contractId === request.mintOfferCid
      );
    case "burn.cancel":
      return (
        "contractId" in command && command.contractId === request.burnRequestCid
      );
    case "preapproval.remove":
      return (
        command.action === "preapproval.remove" &&
        command.contractId === request.preapprovalCid &&
        command.actor === partyId
      );
    case "preapproval.create":
      return (
        command.action === "preapproval.create" &&
        command.receiver === partyId &&
        command.instrumentAdmin === request.instrumentAdmin &&
        sameSet(command.instrumentIds, request.instrumentIds)
      );
    case "transfer":
      return (
        command.action === "transfer" &&
        command.sender === partyId &&
        command.receiver === request.receiver &&
        sameInstrument(command.instrumentId, request.instrumentId) &&
        sameAmount(command.amount, request.amount) &&
        sameDeadline(command.executeBefore) &&
        command.memo === request.memo
      );
    case "burn.request":
      return (
        command.action === "burn.request" &&
        command.holder === partyId &&
        sameInstrument(command.instrumentId, request.instrumentId) &&
        sameAmount(command.amount, request.amount) &&
        sameDeadline(command.executeBefore) &&
        (request.reference === undefined ||
          command.reference === request.reference)
      );
  }
}

/** The proposal's locks (see {@link CantonPrivyOrganizationProposal.locks}). */
function locksOf(command: CantonTokenCommand): readonly string[] {
  const keys: string[] = [];
  switch (command.action) {
    case "transfer":
      keys.push(...command.inputHoldingCids.map((cid) => `holding:${cid}`));
      break;
    case "burn.request":
      keys.push(...command.holdingCids.map((cid) => `holding:${cid}`));
      break;
    case "preapproval.create":
      keys.push(`preapproval:${command.instrumentAdmin}`);
      break;
    default:
      keys.push(`contract:${command.contractId}`);
  }
  return Object.freeze([...new Set(keys)].sort());
}

/** The facts the command itself states (a transfer's or burn's own terms), over what the state said. */
function commandFacts(
  command: CantonTokenCommand,
  partyId: string,
): Omit<
  CantonPrivyOrganizationProposalSummary,
  "title" | "description" | "lines"
> {
  switch (command.action) {
    case "transfer":
      return {
        amount: command.amount,
        instrumentId: command.instrumentId,
        sender: partyId,
        receiver: command.receiver,
        executeBefore: command.executeBefore,
        ...(command.memo !== undefined ? { memo: command.memo } : {}),
      };
    case "burn.request":
      return {
        amount: command.amount,
        instrumentId: command.instrumentId,
        executeBefore: command.executeBefore,
        reference: command.reference,
      };
    default:
      return {};
  }
}

function instrumentOf(id: InstrumentId): CantonInstrumentId {
  return Object.freeze({ admin: id.admin, id: id.id });
}

function sameInstrument(
  left: CantonInstrumentId,
  right: CantonInstrumentId,
): boolean {
  return left.admin === right.admin && left.id === right.id;
}

function sameSet(left: readonly string[], right: readonly string[]): boolean {
  return (
    left.length === right.length && left.every((item) => right.includes(item))
  );
}

/** A positive decimal with at most 10 places, in units of 10^-10, or null. */
function decimalUnits(value: string): bigint | null {
  const match = /^(\d{1,28})(?:\.(\d{1,10}))?$/u.exec(value.trim());
  if (!match) return null;
  const units =
    BigInt(match[1] as string) * 10_000_000_000n +
    BigInt((match[2] ?? "").padEnd(10, "0"));
  return units > 0n ? units : null;
}

function sameAmount(left: string, right: string): boolean {
  const a = decimalUnits(left);
  return a !== null && a === decimalUnits(right);
}

/** A provider that reads as the party and refuses everything else (4200). */
function readOnlyProvider(managed: {
  request(args: {
    readonly method: string;
    readonly params?: unknown;
  }): Promise<unknown>;
}): Cip103Provider {
  return {
    request: async (args) => {
      if (args.method === "ledgerApi") {
        return managed.request({ method: "ledgerApi", params: args.params });
      }
      throw new CantonProviderError(
        CODES.unsupportedMethod,
        "The organization's reader only reads.",
      );
    },
    on: () => undefined,
    removeListener: () => undefined,
  };
}

/**
 * A provider for one node-sdk action: reads (`ledgerApi`) go to the managed provider as the party; the one
 * `prepareExecuteAndWait` is checked (exactly one command, acting as the party only, node-sdk's keys only) and kept, then
 * answered -32000, so node-sdk reports nothing submitted and nothing is signed. A second submission, or one that fails
 * the check, is refused and recorded. Every other method is 4200. Exported for the tests only.
 */
export function createCapturingProvider(
  managed: {
    request(args: {
      readonly method: string;
      readonly params?: unknown;
    }): Promise<unknown>;
  },
  partyId: string,
): {
  readonly provider: Cip103Provider;
  captured(): Captured | null;
  refused(): string | null;
} {
  let captured: Captured | null = null;
  let refused: string | null = null;
  const refuse = (reason: string): never => {
    refused ??= reason;
    throw new CantonProviderError(
      CODES.invalidInput,
      "The organization refused the submission; nothing was signed.",
    );
  };
  const capture = (params: unknown): Captured => {
    if (captured !== null || refused !== null) {
      return refuse("a second submission");
    }
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, [
        "commandId",
        "commands",
        "disclosedContracts",
        "actAs",
      ])
    ) {
      return refuse("unexpected submission fields");
    }
    const { commandId, commands, actAs } = params;
    if (!isCip103CommandId(commandId)) return refuse("an invalid command ID");
    if (!Array.isArray(commands) || commands.length !== 1) {
      return refuse("not exactly one command");
    }
    const command = parseCip103Command(commands[0]);
    if (!command) return refuse("an invalid command");
    const disclosedContracts =
      params["disclosedContracts"] === undefined
        ? []
        : parseCip103DisclosedContracts(params["disclosedContracts"]);
    if (!disclosedContracts) return refuse("invalid disclosed contracts");
    if (!Array.isArray(actAs) || actAs.length !== 1 || actAs[0] !== partyId) {
      return refuse("acting as another party");
    }
    return Object.freeze({ commandId, command, disclosedContracts });
  };
  return {
    provider: {
      request: async (args) => {
        if (args.method === "ledgerApi") {
          return managed.request({ method: "ledgerApi", params: args.params });
        }
        if (args.method === "prepareExecuteAndWait") {
          captured = capture(args.params);
          throw new CantonProviderError(
            CODES.invalidInput,
            "Kept for an organization proposal; nothing was signed or submitted.",
          );
        }
        throw new CantonProviderError(
          CODES.unsupportedMethod,
          "An organization proposal only reads and builds one submission.",
        );
      },
      on: () => undefined,
      removeListener: () => undefined,
    },
    captured: () => captured,
    refused: () => refused,
  };
}
