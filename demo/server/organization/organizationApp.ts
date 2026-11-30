/**
 * The app server of the organization examples: what an app writes once, around the SDK. Its own record of each
 * organization (here a Map; a database in a real app), the CIP-0103 backend with `organization`, and the organization's
 * wallet. Only Privy (`InMemoryPrivyOrganizations`), the participant and the DA registry are simulated; every SDK call
 * is the real one.
 *
 * Server only.
 */
import { normalizeEd25519PublicKeyForCanton } from "@fairmint/canton-protocol/party";
import {
  cantonPrivyOrganizationTokenActions,
  createCantonPrivyCip103Backend,
  createCantonPrivyOrganizationWallet,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCip103Backend,
  type CantonPrivyManagedWallet,
  type CantonPrivyOrganizationActorInput,
  type CantonPrivyOrganizationSignersActorInput,
  type PrivyKeyQuorumOwner,
} from "@fairmint/canton-privy-sdk/server";

import { InMemoryAuthorizationKeyStore } from "../inMemoryPrivy.js";
import {
  SIMULATION_AUDIENCE,
  SIMULATION_SYNCHRONIZER_ID,
  SimulationLedger,
} from "../simulationService.js";
import { InMemoryPrivyOrganizations } from "./inMemoryPrivyOrganizations.js";

/** Who calls the backend: a signed-in person (their Privy user ID, from the app's verified session), or the app's job. */
export interface OrgAuth {
  readonly userId: string;
}

/** The app's background job that resumes proposals (on a schedule, or on Privy's `intent.executed` webhook). */
export const RESUME_JOB: OrgAuth = { userId: "app:resume-job" };

/**
 * The CNTN token actions an organization may take, each `true` or a rule. One list builds both content checks: the
 * wallet's policy and the backend's command policy. The app never names a template.
 */
export const ORG_ACTIONS = cantonPrivyOrganizationTokenActions({
  acceptMintOffer: true,
  rejectMintOffer: true,
  acceptTransferOffer: true,
  rejectTransferOffer: true,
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
  readonly publicKeyBase64: string;
  /** `partyHint::fingerprint`: known from the wallet's key before the party exists. */
  readonly partyId: string;
}

export class OrganizationApp {
  readonly privy: InMemoryPrivyOrganizations;
  readonly ledger: SimulationLedger;
  readonly backend: CantonPrivyCip103Backend<OrgAuth>;
  readonly audience = SIMULATION_AUDIENCE;
  /** The app's authorization key. It is not a member of these organizations' quorums, so it approves nothing. */
  readonly #authorizationKey = new InMemoryAuthorizationKeyStore().get();
  readonly #organizations: Map<string, OrganizationRecord>;

  private constructor(input: {
    readonly privy: InMemoryPrivyOrganizations;
    readonly ledger: SimulationLedger;
    readonly backend: CantonPrivyCip103Backend<OrgAuth>;
    readonly organizations: Map<string, OrganizationRecord>;
  }) {
    this.privy = input.privy;
    this.ledger = input.ledger;
    this.backend = input.backend;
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

    const backend = await createCantonPrivyCip103Backend<OrgAuth>({
      audience: SIMULATION_AUDIENCE,
      // 32+ random bytes, the same on every instance. Rotating it voids pending proposals.
      secret: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      // Required with `organization`. In memory fits one process only: a real app with several instances (or
      // serverless) passes one durable store shared by every instance (a unique row, Redis SET NX without expiry).
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ...(now ? { now } : {}),
      ledger: ledger.transactions,
      synchronizerId: SIMULATION_SYNCHRONIZER_ID,
      // The organization's party, marked `organization: true`: the backend then refuses its writes unless they are an
      // organization's, so `authorizeActor` is always asked, even if this backend's `handle` is also mounted on an
      // HTTP route. This backend serves organizations only: any other account is refused.
      resolveAccount: async (auth, claimed) => {
        const org = byParty(claimed.partyId);
        if (
          !org ||
          normalizeEd25519PublicKeyForCanton(claimed.publicKeyBase64) !==
            normalizeEd25519PublicKeyForCanton(org.publicKeyBase64) ||
          (auth.userId !== RESUME_JOB.userId && !isMember(org, auth))
        ) {
          return null;
        }
        return { ...claimed, organization: true };
      },
      // The command policy built from the declared actions. Asked at prepare and again at execute.
      authorizeCommand: ORG_ACTIONS.commandPolicy({
        ledger: ledger.transactions,
      }),
      onboarding: {
        ledger: ledger.parties,
        authorizeParty: ({ account, partyHint }) =>
          byParty(account.partyId)?.partyHint === partyHint,
      },
      organization: {
        // Deny by default. The members propose, approve and reject; the job only executes and closes.
        authorizeActor: ({
          auth,
          account,
          action,
        }: CantonPrivyOrganizationActorInput<OrgAuth>) => {
          const org = byParty(account.partyId);
          if (!org) return false;
          if (auth.userId === RESUME_JOB.userId) {
            return action === "execute" || action === "close";
          }
          return isMember(org, auth);
        },
        // The app's current declaration of the signers: an operation prepared under other signers never executes.
        keyQuorum: ({ account }) => {
          const org = byParty(account.partyId);
          if (!org) throw new Error("Not an organization's party.");
          return org.keyQuorum;
        },
      },
    });
    return new OrganizationApp({ privy, ledger, backend, organizations });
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
    const { walletId, publicKeyBase64, publicKeyFingerprint } =
      await createCantonPrivyOrganizationWallet({
        wallet: this.#wallet({ ...draft, partyId: null }),
      });
    const record: OrganizationRecord = {
      ...draft,
      walletId,
      publicKeyBase64,
      partyId: `${input.partyHint}::${publicKeyFingerprint}`,
    };
    this.#organizations.set(record.organizationId, record);
    return record;
  }

  /** The organization's `privy-managed` wallet, with the signers the app declares now. */
  wallet(org: OrganizationRecord): CantonPrivyManagedWallet {
    return this.#wallet(org);
  }

  /** What every organization call takes, for the person (or job) acting now. */
  organizationOptions(org: OrganizationRecord, auth: OrgAuth) {
    return {
      wallet: this.wallet(org),
      audience: this.audience,
      partyId: org.partyId,
      backend: this.backend,
      auth,
    };
  }

  /** What every organization party call takes (the ticket names the party). */
  partyOptions(org: OrganizationRecord, auth: OrgAuth) {
    return {
      wallet: this.wallet(org),
      audience: this.audience,
      backend: this.backend,
      auth,
    };
  }

  /**
   * What a signers change takes, for the signed-in person. The policy is the app's: here, only current members act,
   * and the new signers must keep a backup (more members than the threshold), since a single signer, or a threshold
   * every member must meet, loses the wallet, its party and its holdings with one lost login. The SDK enforces none
   * of this.
   */
  signersOptions(org: OrganizationRecord, auth: OrgAuth) {
    return {
      wallet: this.wallet(org),
      authorizeActor: ({
        from,
        to,
      }: CantonPrivyOrganizationSignersActorInput) =>
        from.userIds.includes(auth.userId) &&
        to.userIds.length + to.authorizationPublicKeysDerBase64.length >
          to.threshold,
    };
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
  }): CantonPrivyManagedWallet {
    return {
      kind: "privy-managed",
      resourceKey: `demo/org/${org.organizationId}`,
      displayName: org.displayName,
      authorizationKey: this.#authorizationKey,
      privy: this.privy,
      keyQuorum: org.keyQuorum,
      // The content check: the organization's party topology, then only the declared token actions for its party.
      policy: ORG_ACTIONS.walletPolicy({
        id: `demo-org-policy:${org.organizationId}`,
        privyPolicyIds: [org.policyId],
        partyHint: org.partyHint,
        partyId: org.partyId,
      }),
    };
  }
}
