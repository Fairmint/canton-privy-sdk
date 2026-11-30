/**
 * `createNodeSdkCantonPrivyServer`: {@link createCantonPrivyServer} over `@fairmint/canton-node-sdk`'s
 * `LedgerJsonApiClient`, with the node-sdk ledger and party ports. Server only; re-exported by
 * `@fairmint/canton-privy-sdk/node-sdk`.
 */
import { CantonPrivyError } from "../core/errors.js";
import { isRecord } from "../internal/cip103.js";
import {
  createCantonPrivyServer,
  type CantonPrivyServer,
  type CantonPrivyServerOptions,
} from "../server/handler.js";
import {
  createNodeSdkCip103Ledger,
  type CantonPrivyNodeSdkLedgerClient,
} from "./cip103-ledger.js";
import { createNodeSdkPartyLedger } from "./party-ledger.js";

/** {@link createNodeSdkCantonPrivyServer}'s options: {@link CantonPrivyServerOptions} with node-sdk's client for `ledger`. */
export interface CantonPrivyNodeSdkServerOptions<TApp = unknown> extends Omit<
  CantonPrivyServerOptions<TApp>,
  "ledger"
> {
  /** `@fairmint/canton-node-sdk`'s `LedgerJsonApiClient`. */
  readonly ledgerClient: CantonPrivyNodeSdkLedgerClient;
  /**
   * The participant user prepare and execute run as. The default onboarding port also allocates each new party with
   * it, so the participant grants it `CanActAs` on that party. Without `synchronizerId`, the client also needs a
   * configured party (node-sdk's `getPartyId()`) to look the synchronizer up; construction checks.
   */
  readonly userId: string;
}

/**
 * {@link createCantonPrivyServer} with `ledger` = {@link createNodeSdkCip103Ledger} over `ledgerClient` as `userId`, and,
 * unless `onboarding` is false or names its own `ledger`, `onboarding.ledger` = {@link createNodeSdkPartyLedger} over the
 * same client and user. Every other option, check and default is {@link createCantonPrivyServer}'s.
 */
export async function createNodeSdkCantonPrivyServer<TApp = unknown>(
  options: CantonPrivyNodeSdkServerOptions<TApp>,
): Promise<CantonPrivyServer> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (isRecord(options) && "ledger" in options) {
    throw invalid(
      "Pass ledgerClient (with userId), not ledger: createCantonPrivyServer takes a custom ledger.",
    );
  }
  const { ledgerClient, userId, ...rest } = options;
  if (userId === undefined) {
    throw invalid("userId is required with ledgerClient.");
  }
  // Checks the client and userId.
  const ledger = createNodeSdkCip103Ledger({ ledgerClient, userId });
  if (rest.synchronizerId === undefined && !hasConfiguredParty(ledgerClient)) {
    // The node-sdk port asks the participant for the connected synchronizers on behalf of the client's configured
    // party; without one, every prepare and onboarding would fail with -32603. Say so now.
    throw invalid(
      "Pass synchronizerId, or configure the ledgerClient with a party (node-sdk's getPartyId) so the synchronizer can be looked up.",
    );
  }
  let onboarding = rest.onboarding ?? {};
  if (
    onboarding !== false &&
    isRecord(onboarding) &&
    onboarding.ledger === undefined
  ) {
    // The same participant user that prepares and executes gets CanActAs on each party it allocates.
    onboarding = {
      ...onboarding,
      ledger: createNodeSdkPartyLedger({ ledgerClient, userId }),
    };
  }
  return createCantonPrivyServer<TApp>({ ...rest, ledger, onboarding });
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
