/**
 * `createNodeSdkCantonPrivyServer`: {@link createCantonPrivyServer} over `@fairmint/canton-node-sdk`'s
 * `LedgerJsonApiClient`, with the node-sdk ledger and party ports. Server only; re-exported by
 * `@fairmint/canton-privy-sdk/node-sdk`.
 */
import { CantonPrivyError } from "../core/errors.js";
import { isRecord } from "../internal/cip103.js";
import { createCantonPrivyServer } from "../server/backend/create.js";
import type {
  CantonPrivyServer,
  CantonPrivyServerOptions,
} from "../server/backend/options.js";
import type { CantonPartyPort } from "../server/backend/ports.js";
import {
  createNodeSdkLedgerPort,
  type CantonPrivyNodeSdkLedgerClient,
} from "./cip103-ledger.js";
import { createNodeSdkPartyPort } from "./party-ledger.js";

/**
 * {@link createNodeSdkCantonPrivyServer}'s options: {@link CantonPrivyServerOptions} with node-sdk's client for `ledger`
 * and, by default, `parties`.
 */
export interface CantonPrivyNodeSdkServerOptions<TCaller> extends Omit<
  CantonPrivyServerOptions<TCaller>,
  "ledger" | "parties"
> {
  /** `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient`. */
  readonly ledgerClient: CantonPrivyNodeSdkLedgerClient;
  /**
   * The participant user prepare and execute run as. The default party port also allocates each new party with it, so
   * the participant grants it `CanActAs` on that party. Without `synchronizerId`, the client also needs a configured
   * party (node-sdk's `getPartyId()`) to look the synchronizer up; construction checks.
   */
  readonly userId: string;
  /** Defaults to the node-sdk party port over the same client and user; `false` turns party onboarding off. */
  readonly parties?: CantonPartyPort | false;
}

/**
 * {@link createCantonPrivyServer} with `ledger` = {@link createNodeSdkLedgerPort} over `ledgerClient` as `userId`, and,
 * unless `parties` is false or its own port, `parties` = {@link createNodeSdkPartyPort} over the same client and user.
 * Every other option, check and default is {@link createCantonPrivyServer}'s.
 */
export async function createNodeSdkCantonPrivyServer<TCaller>(
  options: CantonPrivyNodeSdkServerOptions<TCaller>,
): Promise<CantonPrivyServer<TCaller>> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (isRecord(options) && "ledger" in options) {
    throw invalid(
      "Pass ledgerClient (with userId), not ledger: createCantonPrivyServer takes a custom ledger.",
    );
  }
  const { ledgerClient, userId, parties, ...rest } = options;
  if (userId === undefined) {
    throw invalid("userId is required with ledgerClient.");
  }
  // Checks the client and userId.
  const ledger = createNodeSdkLedgerPort({ ledgerClient, userId });
  if (rest.synchronizerId === undefined && !hasConfiguredParty(ledgerClient)) {
    // The node-sdk port asks the participant for the connected synchronizers on behalf of the client's configured
    // party; without one, every prepare and onboarding would fail with -32603. Say so now.
    throw invalid(
      "Pass synchronizerId, or configure the ledgerClient with a party (node-sdk's getPartyId) so the synchronizer can be looked up.",
    );
  }
  // The same participant user that prepares and executes gets CanActAs on each party it allocates.
  const partyPort =
    parties === false
      ? undefined
      : (parties ?? createNodeSdkPartyPort({ ledgerClient, userId }));
  return createCantonPrivyServer<TCaller>({
    ...rest,
    ledger,
    ...(partyPort !== undefined ? { parties: partyPort } : {}),
  });
}

/** Whether node-sdk's client has a party configured (its `getPartyId()` answers one rather than throwing). */
function hasConfiguredParty(
  ledgerClient: CantonPrivyNodeSdkLedgerClient,
): boolean {
  if (typeof ledgerClient.getPartyId !== "function") return false;
  try {
    const party: unknown = ledgerClient.getPartyId();
    return typeof party === "string" && party.length > 0;
  } catch {
    return false;
  }
}
