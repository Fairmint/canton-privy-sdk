/**
 * The app server of the organization examples: what an app writes once, around the SDK. Its own record of each
 * organization (here a Map; a database in a real app), the CIP-0103 backend with `organization`, and the organization's
 * wallet. Only Privy (`InMemoryPrivyOrganizations`), the participant and the DA registry are simulated; every SDK call
 * is the real one.
 *
 * Server only.
 */
import { encodeCantonPublicKey } from "@fairmint/canton-protocol/party";
import { canonicalPrivyUserId } from "@fairmint/canton-privy-sdk";
import {
  cantonPrivyOrganizationTokenActions,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyOrganization,
  type CantonPrivyServer,
  type CantonPrivyOrganizationActorInput,
  type CantonPrivyOrganizationWalletSpec,
  type CantonPrivyOrganizationSignerSet,
  type PrivyKeyQuorumOwner,
} from "@fairmint/canton-privy-sdk/server";

import { parseUnits } from "../decimal.js";
import { SIM_REGISTRAR } from "../simulatedRegistry.js";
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
 * The demo's send policy, the conservative default of a product decision every app makes for itself: an organization
 * sends (and burns) at most this much per proposal, and sends only to a recipient its members saved first
 * (`OrganizationApp.saveRecipient`). The SDK enforces only what the app declares here.
 */
export const ORG_MAX_AMOUNT = "100";

/**
 * The CNTN token actions an organization may take, each `true` or a rule. One list builds both content checks: the
 * wallet's policy and the server's command policy. The app never names a template. `recipientsOf` is the app's saved
 * recipients of an organization's party.
 */
function organizationActions(
  recipientsOf: (partyId: string) => ReadonlySet<string>,
) {
  const withinCap = (amount: string) =>
    (parseUnits(amount) ?? 0n) <= (parseUnits(ORG_MAX_AMOUNT) ?? 0n);
  return cantonPrivyOrganizationTokenActions({
    transfer: ({ partyId, command }) =>
      recipientsOf(partyId).has(command.receiver) && withinCap(command.amount),
    "transfer.accept": true,
    "transfer.reject": true,
    "transfer.withdraw": true,
    "mintOffer.accept": true,
    "mintOffer.reject": true,
    "burn.request": ({ command }) => withinCap(command.amount),
    "burn.cancel": true,
    // Only for the registrar the app works with.
    "preapproval.create": ({ command }) =>
      command.instrumentAdmin === SIM_REGISTRAR,
    "preapproval.remove": true,
  });
}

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
  readonly actions: ReturnType<typeof organizationActions>;
  /** Each organization's saved recipients, by its party (a table in a real app). */
  readonly #recipients: Map<string, Set<string>>;
  /**
   * The messages the app asked an organization to sign, by their exact text, with the party each is for. A real app
   * keeps them in its database: the members' approvals can take hours.
   */
  readonly #messages = new Map<string, string>();
  readonly ledger: SimulationLedger;
  readonly server: CantonPrivyServer<OrgAuth>;
  readonly #organizations: Map<string, OrganizationRecord>;

  private constructor(input: {
    readonly privy: InMemoryPrivyOrganizations;
    readonly ledger: SimulationLedger;
    readonly server: CantonPrivyServer<OrgAuth>;
    readonly organizations: Map<string, OrganizationRecord>;
    readonly actions: ReturnType<typeof organizationActions>;
    readonly recipients: Map<string, Set<string>>;
  }) {
    this.privy = input.privy;
    this.actions = input.actions;
    this.#recipients = input.recipients;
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
    const recipients = new Map<string, Set<string>>();
    const actions = organizationActions(
      (partyId) => recipients.get(partyId) ?? new Set(),
    );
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
        commands: actions.commandPolicy(),
        party: {
          allow: ({ account, partyHint }) =>
            byParty(account.partyId)?.partyHint === partyHint,
        },
        organization: {
          // Deny by default. The members propose, approve and reject; the job only executes, closes and resumes. A
          // signers change is held to the app's signer policy too, and this demo changes no wallet or policy.
          actor: (input: CantonPrivyOrganizationActorInput<OrgAuth>) => {
            const { caller, action } = input;
            if (input.kind === "change") return false;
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
            if (input.kind === "signers") {
              return (
                input.from.userIds.includes(
                  canonicalPrivyUserId(caller.userId),
                ) && keepsBackup(input.to)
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
    return new OrganizationApp({
      privy,
      ledger,
      server,
      organizations,
      actions,
      recipients,
    });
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
      actions: this.actions.actions,
      auth,
    });
  }

  /**
   * Records a message the app will ask the organization to sign (`propose({ kind: "message" })`): the wallet's policy
   * signs only these, for this organization's party.
   */
  issueMessage(org: OrganizationRecord, message: string): void {
    this.#messages.set(message, org.partyId);
  }

  /** Takes an issued message back, once: true when the app issued it for this organization and had not taken it. */
  takeMessage(org: OrganizationRecord, message: string): boolean {
    if (this.#messages.get(message) !== org.partyId) return false;
    this.#messages.delete(message);
    return true;
  }

  /**
   * Saves a recipient the organization may send to (the app's send policy). A real app records who saved it and when,
   * and may require the members' approval for the address book itself.
   */
  saveRecipient(org: OrganizationRecord, partyId: string): void {
    const saved = this.#recipients.get(org.partyId) ?? new Set<string>();
    saved.add(partyId);
    this.#recipients.set(org.partyId, saved);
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
      // The content check: the organization's party topology, then only the declared token actions for its party,
      // and only messages this app issued for that party.
      policy: this.actions.walletPolicy({
        id: `demo-org-policy:${org.organizationId}`,
        privyPolicyIds: [org.policyId],
        partyHint: org.partyHint,
        partyId: org.partyId,
        messages: ({ partyId, message }) =>
          this.#messages.get(message) === partyId,
      }),
    };
  }
}

/**
 * The app's signer policy for a signers change (asked through `policy.organization.actor`, `kind: "signers"`): only
 * current members act, and the new signers must keep a backup (more members than the threshold), since a single
 * signer, or a threshold every member must meet, loses the wallet, its party and its holdings with one lost login (a
 * disaster-recovery risk). The SDK enforces none of this.
 */
function keepsBackup(to: CantonPrivyOrganizationSignerSet): boolean {
  return to.userIds.length + to.publicKeysDer.length > to.threshold;
}
