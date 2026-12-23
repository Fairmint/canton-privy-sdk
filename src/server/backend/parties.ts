/** Party onboarding: `prepareParty`, `findParty` and `listParties`. */

import {
  discoverExternalParties,
  type ExternalPartyDiscovery,
  isExternalPartyDiscoveryError,
  isPartyHint,
} from "@fairmint/canton-protocol/party";
import type { Cip103Account } from "../../core/cip103-types.js";
import { CantonPrivyError } from "../../core/errors.js";
import { CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
import type {
  CantonPrivyRpcOps,
  CantonPrivyTopologyHosting,
} from "../../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isRecord,
} from "../../internal/cip103.js";
import type { CantonPrivyJsonValue } from "../../internal/issuer.js";
import { cantonPublicKeyFingerprint } from "../../internal/keys.js";
import { partyHostingOf, singleHosting } from "../../internal/party-hosting.js";
import { checkPartyTopology } from "../party-topology.js";
import type { BackendContext } from "./context.js";
import {
  CantonPrivyPartyRefusedError,
  ledgerFailure,
  partyRefusalData,
  privyOutageFailure,
} from "./errors.js";
import { assertActor, currentSignersDigest } from "./organization-op.js";
import { recordDecision, tracedStep } from "./decisions.js";
import type { CantonPartyPort } from "./ports.js";
import { resolveSynchronizer } from "./prepare.js";

/** The most party hints one `listParties` looks up exactly, bounding its participant lookups. */
const MAX_LISTED_HINTS = 8;

export interface PartyState {
  readonly topologyTransactions: readonly string[];
  readonly partyHint: string;
  readonly [key: string]: CantonPrivyJsonValue;
}

/**
 * The hosting a party is created with now: the server's `partyHosting`, else this participant alone. `includesOwn` is
 * false when the option does not list this participant, which then cannot create the party. A failure to name the
 * participant creates nothing.
 */
export async function hostingInForce<TAuth>(
  ctx: BackendContext<TAuth>,
  party: NonNullable<BackendContext<TAuth>["onboarding"]>,
): Promise<{
  readonly hosting: CantonPrivyTopologyHosting;
  /** What a party without a stated hosting has: this participant alone. */
  readonly single: CantonPrivyTopologyHosting;
  readonly includesOwn: boolean;
}> {
  const own = await participantUid(ctx, party);
  const single = singleHosting(own);
  const hosting = ctx.partyHosting ?? single;
  return {
    hosting,
    single,
    includesOwn: hosting.participants.some(
      (host) => host.participantUid === own,
    ),
  };
}

/** The port's participant. A failure creates nothing. */
async function participantUid<TAuth>(
  ctx: BackendContext<TAuth>,
  party: NonNullable<BackendContext<TAuth>["onboarding"]>,
): Promise<string> {
  const { fail } = ctx;
  let value: unknown;
  try {
    value = await party.ledger.participantId();
  } catch (error) {
    throw ledgerFailure(
      ctx,
      error,
      "The ledger could not name its participant.",
      { submitted: false },
      true,
    );
  }
  if (typeof value !== "string") {
    throw fail(
      CODES.internalError,
      "The ledger returned an invalid participant id.",
      { submitted: false },
    );
  }
  return value;
}

export async function prepareParty<TAuth>(
  ctx: BackendContext<TAuth>,
  party: NonNullable<BackendContext<TAuth>["onboarding"]>,
  account: Cip103Account,
  params: unknown,
  auth: TAuth,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyRpcOps["prepareParty"]["result"]> {
  const {
    organization,
    organizationPartyMaxTtlMs,
    issuer,
    organizationPartyIssuer,
    ttlMs,
    fail,
    badParams,
  } = ctx;
  if (
    !isRecord(params) ||
    !hasOnlyKeys(params, ["requestId", "partyHint", "organization"]) ||
    !isBoundedIdentifier(params["requestId"]) ||
    !isBoundedIdentifier(params["partyHint"])
  ) {
    throw badParams(
      "prepareParty takes { requestId, partyHint, organization? }.",
    );
  }
  const requestId = params["requestId"];
  const partyHint = params["partyHint"];
  if (
    partyHint.includes("::") ||
    account.partyId !==
      `${partyHint}::${cantonPublicKeyFingerprint(account.publicKeyDer)}`
  ) {
    throw badParams("partyHint must be the account's party hint.");
  }
  // An organization's party proposal: the organization's actor hook first (deny by default), then the party policy.
  const organizationParam = params["organization"];
  let requestedTtlMs: number | undefined;
  let signers: string | undefined;
  if (organizationParam !== undefined) {
    if (!organization) {
      throw fail(CODES.invalidParams, "Organization approval is not offered.", {
        submitted: false,
      });
    }
    if (
      !isRecord(organizationParam) ||
      !hasOnlyKeys(organizationParam, ["ttlMs"]) ||
      (organizationParam["ttlMs"] !== undefined &&
        (typeof organizationParam["ttlMs"] !== "number" ||
          !Number.isSafeInteger(organizationParam["ttlMs"]) ||
          organizationParam["ttlMs"] < 1_000 ||
          organizationParam["ttlMs"] > organizationPartyMaxTtlMs))
    ) {
      throw badParams(
        `organization takes { ttlMs? }, from 1 second to ${String(organizationPartyMaxTtlMs)} ms.`,
      );
    }
    requestedTtlMs = organizationParam["ttlMs"] as number | undefined;
    await tracedStep(ctx, "organization.actor", () =>
      assertActor(ctx, organization, {
        caller: auth,
        account,
        action: "propose",
        kind: "party",
      }),
    );
    // The signers it is proposed under: its allocation is refused once they change.
    signers = await currentSignersDigest(
      ctx,
      organization,
      auth,
      account,
      "party",
    );
  }
  let allowed: unknown;
  try {
    allowed = await party.allow({ caller: auth, account, partyHint });
  } catch (error) {
    if (error instanceof CantonPrivyPartyRefusedError) {
      recordDecision(ctx, "party.allow", {
        code: "DENIED",
        reason: error.reason,
      });
      throw fail(
        CODES.invalidInput,
        "Party not allowed.",
        { ...partyRefusalData(error), submitted: false },
        error,
      );
    }
    recordDecision(ctx, "party.allow", { code: "THREW" });
    throw (
      privyOutageFailure(ctx, error) ??
      fail(CODES.internalError, "The party policy failed.", undefined, error)
    );
  }
  if (allowed !== true) {
    recordDecision(ctx, "party.allow", { code: "DENIED" });
    throw fail(CODES.invalidInput, "Party not allowed.");
  }
  recordDecision(ctx, "party.allow");
  // With `partyHosting`, a list without this participant is refused before anything is asked for.
  let hosting: CantonPrivyTopologyHosting | undefined;
  if (ctx.partyHosting !== undefined) {
    const inForce = await hostingInForce(ctx, party);
    if (!inForce.includesOwn) {
      throw fail(
        CODES.internalError,
        "The server's partyHosting does not list its own participant.",
        { submitted: false },
      );
    }
    hosting = inForce.hosting;
  }
  const synchronizerId = await resolveSynchronizer(
    ctx,
    undefined,
    [],
    undefined,
    signal,
  );
  let topology: Awaited<ReturnType<CantonPartyPort["generateTopology"]>>;
  try {
    topology = await party.ledger.generateTopology({
      partyHint,
      publicKeyDer: account.publicKeyDer,
      publicKeyFingerprint: cantonPublicKeyFingerprint(account.publicKeyDer),
      synchronizerId,
      ...(ctx.partyHosting !== undefined
        ? { hosting: partyHostingOf(ctx.partyHosting) }
        : {}),
      ...(signal !== undefined ? { signal } : {}),
    });
  } catch (error) {
    throw ledgerFailure(
      ctx,
      error,
      "The ledger could not prepare the party.",
      { submitted: false },
      false,
      signal,
    );
  }
  if (
    !isRecord(topology) ||
    topology.partyId !== account.partyId ||
    typeof topology.multiHashHex !== "string" ||
    !Array.isArray(topology.topologyTransactions) ||
    topology.topologyTransactions.length === 0 ||
    !topology.topologyTransactions.every(
      (transaction) =>
        typeof transaction === "string" && transaction.length > 0,
    )
  ) {
    throw fail(
      CODES.internalError,
      "The ledger returned an invalid party topology.",
    );
  }
  // Never the participant's word for what the key signs: the topology must be exactly this party, on exactly these hosts,
  // with this key alone, and its multi-hash is recomputed from the bytes; refused before any signature or app hook.
  const checked = checkPartyTopology(
    topology.topologyTransactions,
    topology.multiHashHex,
    {
      partyId: account.partyId,
      publicKeyDer: account.publicKeyDer,
      hosting: hosting ?? (await hostingInForce(ctx, party)).hosting,
    },
  );
  if (!checked.ok) {
    throw fail(
      CODES.internalError,
      "The party topology could not be verified against the request; nothing was signed.",
      { submitted: false, category: "integrity" },
      checked.cause,
    );
  }
  try {
    return await (
      organizationParam !== undefined ? organizationPartyIssuer : issuer
    ).issue<PartyState>({
      requestId,
      purpose: "external-party-topology",
      partyId: account.partyId,
      publicKeyDer: account.publicKeyDer,
      synchronizerId,
      payloadHex: checked.multiHashHex,
      context: { partyHint },
      // Read from the topology's bytes, for the approval.
      ...(ctx.partyHosting !== undefined ? { hosting: checked.hosting } : {}),
      state: {
        topologyTransactions: [...topology.topologyTransactions],
        partyHint,
        // Allocated only through `allocateParty` with `organization: true`, which asks the actor hook and claims it,
        // and only while the organization's signers are still these.
        ...(organizationParam !== undefined && signers !== undefined
          ? { organization: true, signers }
          : {}),
      },
      ...(requestedTtlMs !== undefined ? { ttlMs: requestedTtlMs } : {}),
    });
  } catch (error) {
    throw fail(
      CODES.internalError,
      "The party topology could not be issued.",
      undefined,
      error,
    );
  }
}

/**
 * The exact party `partyHint::fingerprint` of the caller's key. Its existence proves the key: the namespace is the
 * key's fingerprint, already checked against the claimed key, which `policy.account` tied to the caller.
 */
export async function findParty<TAuth>(
  ctx: BackendContext<TAuth>,
  party: NonNullable<BackendContext<TAuth>["onboarding"]>,
  account: Cip103Account,
  params: unknown,
  auth: TAuth,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyRpcOps["findParty"]["result"]> {
  const { fail, badParams } = ctx;
  if (
    !isRecord(params) ||
    !hasOnlyKeys(params, ["partyHint"]) ||
    !isBoundedIdentifier(params["partyHint"])
  ) {
    throw badParams("findParty takes { partyHint }.");
  }
  const partyHint = params["partyHint"];
  const publicKeyFingerprint = cantonPublicKeyFingerprint(account.publicKeyDer);
  if (
    partyHint.includes("::") ||
    account.partyId !== `${partyHint}::${publicKeyFingerprint}`
  ) {
    throw badParams("partyHint must be the account's party hint.");
  }
  let found: unknown;
  try {
    found = await party.ledger.findParty({
      partyId: account.partyId,
      publicKeyDer: account.publicKeyDer,
      publicKeyFingerprint,
      ...(signal !== undefined ? { signal } : {}),
    });
  } catch (error) {
    throw ledgerFailure(
      ctx,
      error,
      "The ledger could not look up the party.",
      undefined,
      true,
      signal,
    );
  }
  if (
    !isRecord(found) ||
    typeof found["exists"] !== "boolean" ||
    (found["hostedHere"] !== undefined &&
      typeof found["hostedHere"] !== "boolean")
  ) {
    throw fail(
      CODES.internalError,
      "The ledger returned an invalid party lookup.",
    );
  }
  if (!found["exists"]) return { partyId: account.partyId, exists: false };
  if (found["hostedHere"] === false) {
    throw fail(
      CODES.invalidInput,
      "The party exists but is not hosted on this participant.",
      { category: "not-allowed" },
    );
  }
  try {
    await party.onAllocated?.(
      Object.freeze({
        caller: auth,
        account,
        partyId: account.partyId,
        partyHint,
        outcome: "recovered",
        recovered: true,
      }),
    );
  } catch (error) {
    throw fail(
      CODES.internalError,
      "The party exists but the app could not record it; onboard again to recover it.",
      { partyId: account.partyId },
      error,
    );
  }
  return { partyId: account.partyId, exists: true };
}

/**
 * Every party of the caller's key: the port's list, filtered again to the key's namespace, plus exact lookups of the
 * requested hints the list did not show, each stopped by the request's `signal`. Never records anything.
 */
export async function listParties<TAuth>(
  ctx: BackendContext<TAuth>,
  party: NonNullable<BackendContext<TAuth>["onboarding"]>,
  account: Cip103Account,
  params: unknown,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyRpcOps["listParties"]["result"]> {
  const { fail, badParams } = ctx;
  const hintsParam = isRecord(params) ? params["hints"] : undefined;
  if (
    (params !== undefined &&
      (!isRecord(params) || !hasOnlyKeys(params, ["hints"]))) ||
    (hintsParam !== undefined &&
      (!Array.isArray(hintsParam) ||
        hintsParam.length > MAX_LISTED_HINTS ||
        !hintsParam.every(
          // Canton's rule for a hint: at most 185 Daml-LF Party characters, no `::` and no trailing `:`.
          (hint) => isBoundedIdentifier(hint) && isPartyHint(hint),
        )))
  ) {
    throw badParams(
      `listParties takes { hints? } with at most ${MAX_LISTED_HINTS} party hints.`,
    );
  }
  const publicKeyDer = account.publicKeyDer;
  const publicKeyFingerprint = cantonPublicKeyFingerprint(publicKeyDer);
  // A hint of at most 185 characters always gives a party ID of at most 255 (a fingerprint has 68): no hint passed
  // above names a party that cannot exist.
  const requestedHints = (hintsParam as string[] | undefined) ?? [];
  const ledger = party.ledger;
  // canton-protocol's discovery: the port's list, filtered to the key's namespace, plus exact lookups of the requested hints
  // the list did not show, even when it says complete (a cached scan can predate a party another server instance
  // allocated since). Each port call gets the request's signal and is raced against it.
  let discovered: ExternalPartyDiscovery;
  try {
    discovered = await discoverExternalParties({
      publicKeyFingerprint,
      hints: requestedHints,
      ...(signal ? { signal } : {}),
      listParties: async (request) =>
        ledger.listParties({
          publicKeyDer,
          publicKeyFingerprint,
          ...(request.signal ? { signal: request.signal } : {}),
        }),
      // Discovery hands its lookups no signal, so the port gets the request's own.
      findParty: async (request) =>
        ledger.findParty({
          partyId: request.partyId,
          publicKeyDer,
          publicKeyFingerprint,
          ...(signal !== undefined ? { signal } : {}),
        }),
    });
  } catch (error) {
    if (!isExternalPartyDiscoveryError(error)) throw error;
    switch (error.code) {
      case "INVALID_INPUT":
        // A requested hint discovery refuses: the caller's params.
        throw badParams(
          `listParties takes { hints? } with at most ${MAX_LISTED_HINTS} party hints.`,
        );
      case "INVALID_RESPONSE":
        throw fail(
          CODES.internalError,
          error.partyId === undefined
            ? "The ledger returned an invalid party list."
            : "The ledger returned an invalid party lookup.",
        );
      case "ABORTED":
        throw ledgerFailure(
          ctx,
          new CantonPrivyError("TRANSPORT_FAILED", "transport", error.message),
          error.partyId === undefined
            ? "The ledger could not list the parties."
            : "The ledger could not look up the party.",
          undefined,
          true,
          signal,
        );
      case "LIST_FAILED":
        throw ledgerFailure(
          ctx,
          error.cause,
          "The ledger could not list the parties.",
          undefined,
          true,
          signal,
        );
      case "LOOKUP_FAILED":
        throw ledgerFailure(
          ctx,
          error.cause,
          "The ledger could not look up the party.",
          undefined,
          true,
          signal,
        );
      default:
        throw error;
    }
  }
  return Object.freeze({
    parties: discovered.parties,
    complete: discovered.complete,
  });
}
