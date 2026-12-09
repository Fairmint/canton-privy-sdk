/**
 * The app server of the organization examples: what an app writes once, around the SDK. Its own record of each
 * organization (here a Map; a database in a real app), the CIP-0103 backend with `organization`, and the organization's
 * wallet. Only Privy (`InMemoryPrivyOrganizations`), the participant and the DA registry are simulated; every SDK call
 * is the real one.
 *
 * Server only.
 */
import { encodeCantonPublicKey } from "@fairmint/canton-protocol/party";
import {
  cantonPrivyOrganizationTokenActions,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyOrganization,
  type CantonPrivyServer,
  type CantonPrivyOrganizationActorInput,
  type CantonPrivyOrganizationWalletSpec,
  type PrivyKeyQuorumOwner,
} from "@fairmint/canton-privy-sdk/server";

import {
  SIMULATION_AUDIENCE,
  SIMULATION_NETWORK_ID,
  SIMULATION_SYNCHRONIZER_ID,
  SimulationLedger,
} from "../simulationService.js";
import { InMemoryPrivyOrganizations } from "./inMemoryPrivyOrganizations.js";

/** Who calls the server: a signed-in person (their Privy user ID, from the app's verified session), or the app's job. */
export interface OrgAuth {
  readonly userId: string;
}

/** The app's background job that resumes proposals (on a schedule, or on Privy's `intent.executed` webhook). */
export const RESUME_JOB: OrgAuth = { userId: "app:resume-job" };

/**
 * The token actions an organization may take, every one `true`: who receives what, and how much, is the organization's
 * decision, made by its members' approvals. One list builds both content checks (the wallet's policy and the server's
 * command policy), which check only that a command is exactly the action proposed, for the organization's party. The
 * app never names a template.
 */
const ORG_ACTIONS = cantonPrivyOrganizationTokenActions({
  transfer: true,
  "transfer.accept": true,
  "transfer.reject": true,
  "transfer.withdraw": true,
  "mintOffer.accept": true,
  "mintOffer.reject": true,
  "burn.request": true,
  "burn.cancel": true,
  "preapproval.create": true,
  "preapproval.remove": true,
  "lock.release": true,
});

/** The app's own record of one organization (a database row in a real app). */
export interface OrganizationRecord {
  /** The app's stable, unique ID for the organization. */
  readonly organizationId: string;
  readonly displayName: string;
  /** The party ID's hint: public and permanent on the ledger, so an app label, never personal data. */
  readonly partyHint: string;
  /** The organization's signers as the app declares them. Replaced only once a signers change executed. */
  keyQuorum: PrivyKeyQuorumOwner;
  readonly policyId: string;
  readonly walletId: string;
  /** The wallet's Ed25519 key, base64: the party's only key, for the organization's whole life. */
  readonly publicKeyDer: string;
  /** `partyHint::fingerprint`: known from the wallet's key before the party exists. */
  readonly partyId: string;
}

export class OrganizationApp {
  readonly privy: InMemoryPrivyOrganizations;
  /** The organization's declared token actions: the same list builds the wallet's and the server's policy. */
  readonly actions = ORG_ACTIONS;
  readonly ledger: SimulationLedger;
  readonly server: CantonPrivyServer<OrgAuth>;
  readonly #organizations: Map<string, OrganizationRecord>;

  private constructor(input: {
    readonly privy: InMemoryPrivyOrganizations;
    readonly ledger: SimulationLedger;
    readonly server: CantonPrivyServer<OrgAuth>;
    readonly organizations: Map<string, OrganizationRecord>;
  }) {
    this.privy = input.privy;
    this.ledger = input.ledger;
    this.server = input.server;
    this.#organizations = input.organizations;
  }

  static async create(
    options: { readonly now?: () => number } = {},
  ): Promise<OrganizationApp> {
    const now = options.now;
    const privy = new InMemoryPrivyOrganizations(now ? { now } : {});
    const ledger = new SimulationLedger(now ? { now } : {});
    const organizations = new Map<string, OrganizationRecord>();
    const byParty = (partyId: string) =>
      [...organizations.values()].find((org) => org.partyId === partyId);
    const isMember = (org: OrganizationRecord, auth: OrgAuth) =>
      org.keyQuorum.userIds.includes(auth.userId);

    const server = await createCantonPrivyServer<OrgAuth>({
      audience: SIMULATION_AUDIENCE,
      networkId: SIMULATION_NETWORK_ID,
      // 32+ random bytes, the same on every instance. Rotating it voids pending proposals.
      secret: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      // Required with `organization`. In memory fits one process only: a real app with several instances (or
      // serverless) passes one durable store shared by every instance (a unique row, Redis SET NX without expiry).
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ...(now ? { now } : {}),
      ledger: ledger.transactions,
      parties: ledger.parties,
      synchronizerId: SIMULATION_SYNCHRONIZER_ID,
      // Privy's server-wallet API (in memory here; a real app passes `privyServerWallets(client, { authorizationKey })`):
      // `server.organization(...)` reaches it, and it names the app's authorization key. That key is not a member of
      // these organizations' quorums, so it approves nothing.
      privy,
      policy: {
        // The demo serves its organizations in process only; no HTTP route writes.
        writes: () => false,
        // The organization's party, marked `organization: true`: the server then refuses its writes unless they are
        // an organization's, so `policy.organization.actor` is always asked, even if `handle` is also mounted on an
        // HTTP route. This server serves organizations only: any other account is refused.
        account: async (auth, claimed) => {
          const org = byParty(claimed.partyId);
          if (
            !org ||
            encodeCantonPublicKey(claimed.publicKeyDer) !==
              encodeCantonPublicKey(org.publicKeyDer) ||
            (auth.userId !== RESUME_JOB.userId && !isMember(org, auth))
          ) {
            return null;
          }
          return { ...claimed, organization: true };
        },
        // The command policy built from the declared actions. Asked at prepare and again at execute.
        commands: ORG_ACTIONS.commandPolicy(),
        party: {
          allow: ({ account, partyHint }) =>
            byParty(account.partyId)?.partyHint === partyHint,
        },
        organization: {
          // Deny by default. The members propose, approve and reject anything; the job only executes, closes and
          // resumes. What the organization does is its members' decision, not the app's.
          actor: (input: CantonPrivyOrganizationActorInput<OrgAuth>) => {
            const { caller, action } = input;
            const org =
              input.account === undefined
                ? undefined
                : byParty(input.account.partyId);
            if (!org) return false;
            if (caller.userId === RESUME_JOB.userId) {
              return (
                action === "execute" ||
                action === "close" ||
                action === "resume"
              );
            }
            return isMember(org, caller);
          },
        },
      },
      organization: {
        // The app's current declaration of the signers: an operation prepared under other signers never executes.
        keyQuorum: ({ account }) => {
          const org = byParty(account.partyId);
          if (!org) throw new Error("Not an organization's party.");
          return org.keyQuorum;
        },
      },
    });
    return new OrganizationApp({ privy, ledger, server, organizations });
  }

  /**
   * Creates an organization: its Privy key quorum and the policy the quorum owns, then its wallet. Members and
   * threshold come from the app's own decision, never from request input. A real app calls
   * `createPrivyNodeOrganizationQuorum` (`@fairmint/canton-privy-sdk/privy-node`) for the first step.
   */
  async createOrganization(input: {
    readonly organizationId: string;
    readonly displayName: string;
    readonly partyHint: string;
    readonly userIds: readonly string[];
    readonly threshold: number;
  }): Promise<OrganizationRecord> {
    const { keyQuorum, policyId } = this.privy.createKeyQuorum(input);
    const draft = {
      organizationId: input.organizationId,
      displayName: input.displayName,
      partyHint: input.partyHint,
      keyQuorum,
      policyId,
    };
    // Finds or creates the quorum-owned wallet and checks it exactly. Safe to repeat.
    const { walletId, publicKeyDer, publicKeyFingerprint } = await this.server
      .organization({ wallet: this.#wallet({ ...draft, partyId: null }) })
      .createWallet();
    const record: OrganizationRecord = {
      ...draft,
      walletId,
      publicKeyDer,
      partyId: `${input.partyHint}::${publicKeyFingerprint}`,
    };
    this.#organizations.set(record.organizationId, record);
    return record;
  }

  /** The organization's wallet, with the signers the app declares now. */
  wallet(org: OrganizationRecord): CantonPrivyOrganizationWalletSpec {
    return this.#wallet(org);
  }

  /**
   * The organization, bound to the server for the caller acting now (`auth`, from the app's verified session, never
   * from the request body): every organization call goes through it.
   */
  organization(
    org: OrganizationRecord,
    auth: OrgAuth,
  ): CantonPrivyOrganization<OrgAuth> {
    return this.server.organization({
      wallet: this.wallet(org),
      partyId: org.partyId,
      actions: ORG_ACTIONS.actions,
      auth,
    });
  }

  /** Adopts a signers change the SDK reported `executed`: from now on, the organization's declaration. */
  adoptSigners(org: OrganizationRecord, keyQuorum: PrivyKeyQuorumOwner): void {
    org.keyQuorum = keyQuorum;
  }

  /** The simulated registrar offers the organization's party a mint (the registrar acts, not the organization). */
  offerMint(org: OrganizationRecord, amount: number): { contractId: string } {
    return this.ledger.faucetMintOffer(org.partyId, amount);
  }

  #wallet(org: {
    readonly organizationId: string;
    readonly displayName: string;
    readonly partyHint: string;
    readonly keyQuorum: PrivyKeyQuorumOwner;
    readonly policyId: string;
    readonly partyId: string | null;
  }): CantonPrivyOrganizationWalletSpec {
    return {
      resourceKey: `demo/org/${org.organizationId}`,
      displayName: org.displayName,
      keyQuorum: org.keyQuorum,
      // The content check: the organization's party topology, then the declared token actions and messages, for
      // its party only.
      policy: ORG_ACTIONS.walletPolicy({
        id: `demo-org-policy:${org.organizationId}`,
        privyPolicyIds: [org.policyId],
        partyHint: org.partyHint,
        partyId: org.partyId,
      }),
    };
  }
}
