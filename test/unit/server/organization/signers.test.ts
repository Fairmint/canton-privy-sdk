/**
 * Organization signers: changing an organization wallet's key quorum (users, keys and threshold) through a Privy
 * key-quorum update intent the current signers approve. Privy is the in-memory fake of the organization tests, which
 * applies an executed update to the wallet's owner quorum.
 */
import type { ServerWalletConfig } from "../../../../src/server/managed/types.js";
import { describe, expect, it, vi } from "vitest";

import {
  CantonProviderError,
  CantonPrivyError,
  type Cip103Command,
} from "../../../../src/index.js";
import {
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyOrganizationPartyTicket,
  type CantonPrivyReplayStore,
  type PrivyIntentRecord,
  type CantonPrivyOrganizationSignersTicket,
  type CantonPrivyOrganizationTransactionTicket,
  type PrivyKeyQuorumOwner,
} from "../../../../src/server.js";
import {
  type OrganizationSignersHookInput,
  approveCantonPrivyOrganizationSigners,
  proposeCantonPrivyOrganizationSigners,
  recoverCantonPrivyOrganizationSigners,
  rejectCantonPrivyOrganizationSigners,
  resumeCantonPrivyOrganizationSigners,
} from "../../../../src/server/organization/signers.js";
import {
  approveCantonPrivyOrganizationTransaction,
  resumeCantonPrivyOrganizationTransaction,
} from "../../../../src/server/organization/transaction.js";
import {
  proposeCantonPrivyOrganizationParty,
  resumeCantonPrivyOrganizationParty,
} from "../../../../src/server/organization/party.js";
import { createAuthorizationKey } from "../../../support/index.js";
import {
  ALICE,
  BOB,
  CAROL,
  HOUR,
  JWTS,
  fakeApprovalSignature,
  MALLORY,
  NOW,
  setup,
  type OrganizationEnv,
  proposeOrganizationTransaction,
} from "../../../support/privy-organization.js";
import {
  ORGANIZATION_SIGNERS_MAX_TTL_MS,
  type CantonPrivyOrganizationSigners,
} from "../../../../src/server/organization/signers.js";
import {
  keyQuorumDigest,
  sameQuorum,
} from "../../../../src/server/organization/signers-intent.js";
import { validateKeyQuorumOwner } from "../../../../src/server/managed/wallet.js";

const DAVE = "did:privy:dave";
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";

function mintOfferCommand(
  contractId = "00d100000000000000000000000000000000000000000000000000000000000000",
): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId,
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

/** A 2-of-3 user quorum (Alice, Bob, Carol), the app's key not a member unless asked. */
async function signersSetup(
  options: {
    readonly appKeyMember?: boolean;
    readonly replayStore?: CantonPrivyReplayStore;
    readonly threshold?: number;
  } = {},
) {
  const env = await setup({
    appKeyMember: options.appKeyMember ?? false,
    ...(options.threshold !== undefined
      ? { threshold: options.threshold }
      : {}),
    ...(options.replayStore !== undefined
      ? { replayStore: options.replayStore }
      : {}),
  });
  const authorizeActor = vi.fn(
    (
      _input: OrganizationSignersHookInput,
      _options: { readonly signal?: AbortSignal },
    ): boolean | Promise<boolean> => true,
  );
  /** The signers calls' options, with the app's declaration (`env.quorum` unless given). */
  const base = (declared: PrivyKeyQuorumOwner = env.quorum) => ({
    wallet: { ...env.wallet, keyQuorum: declared },
    authorizeActor,
    now: env.now,
  });
  return { ...env, signersActor: authorizeActor, signers: base };
}

type SignersEnv = Awaited<ReturnType<typeof signersSetup>>;

/** Replaces Bob by Dave, threshold 2 (keys unchanged: none). */
const REPLACE_BOB: CantonPrivyOrganizationSigners = {
  threshold: 2,
  userIds: [ALICE, CAROL, DAVE],
  authorizationPublicKeysDer: [],
};

function target(env: OrganizationEnv, to: CantonPrivyOrganizationSigners) {
  return { keyQuorumId: env.quorum.keyQuorumId, ...to };
}

async function propose(
  env: SignersEnv,
  to: CantonPrivyOrganizationSigners = REPLACE_BOB,
): Promise<CantonPrivyOrganizationSignersTicket> {
  const status = await proposeCantonPrivyOrganizationSigners({
    ...env.signers(),
    to,
    ttlMs: 3 * 24 * HOUR,
  });
  expect(status.status).toBe("pending");
  // Stored by the app (JSON) and read back on another instance.
  return JSON.parse(
    JSON.stringify(status.ticket),
  ) as CantonPrivyOrganizationSignersTicket;
}

function approve(
  env: SignersEnv,
  ticket: CantonPrivyOrganizationSignersTicket,
  userId: string,
  declared: PrivyKeyQuorumOwner = env.quorum,
) {
  return approveCantonPrivyOrganizationSigners({
    ...env.signers(declared),
    ticket,
    approval: { userId, jwt: JWTS[userId] ?? "jwt.unknown.signature" },
  });
}

/** Every Privy write the SDK can make. */
function privyWrites(env: OrganizationEnv): number {
  const { adapter } = env.privy;
  return (
    adapter.createKeyQuorumUpdateIntent.mock.calls.length +
    adapter.authorizeIntent.mock.calls.length +
    adapter.rejectIntent.mock.calls.length +
    adapter.createRawSignIntent.mock.calls.length +
    adapter.rawSign.mock.calls.length
  );
}

async function proposeTransaction(
  env: SignersEnv,
  wallet: ServerWalletConfig = env.wallet,
  commandId = "org-cmd-1",
): Promise<CantonPrivyOrganizationTransactionTicket> {
  const status = await proposeOrganizationTransaction({
    ...env.base(ALICE),
    wallet,
    ttlMs: HOUR,
    commands: [mintOfferCommand()],
    commandId,
  });
  expect(status.status).toBe("pending");
  return status.ticket;
}

async function proposeParty(
  env: SignersEnv,
): Promise<CantonPrivyOrganizationPartyTicket> {
  const status = await proposeCantonPrivyOrganizationParty({
    ...env.partyBase(ALICE),
    partyHint: "acme",
    ttlMs: 2 * 24 * HOUR,
  });
  if (status.status !== "pending") throw new Error("not pending");
  return status.ticket;
}

/** Members approve an intent at Privy directly (their own client), without the SDK. */
async function authorizeAtPrivy(
  env: SignersEnv,
  intentId: string,
  userIds: readonly string[],
): Promise<void> {
  for (const userId of userIds) {
    await env.privy.adapter.authorizeIntent({
      intentId,
      userJwt: JWTS[userId] as string,
    });
  }
}

/** Replaces Bob by Dave (adopted, with the old declaration), and returns the new declaration. */
async function replaceBob(env: SignersEnv): Promise<PrivyKeyQuorumOwner> {
  const ticket = await propose(env);
  await approve(env, ticket, ALICE);
  await expect(approve(env, ticket, CAROL)).resolves.toMatchObject({
    status: "executed",
  });
  return target(env, REPLACE_BOB);
}

/** Every raw-sign intent the adapter reads back reports these approvals instead of Privy's. */
function reportApprovals(
  env: SignersEnv,
  approvals: Extract<
    PrivyIntentRecord,
    { intentType: "RAW_SIGN" }
  >["approvals"],
): void {
  const real = env.privy.adapter.getIntent.getMockImplementation()!;
  env.privy.adapter.getIntent.mockImplementation(async (input) => {
    const record = await real(input);
    return record.intentType === "RAW_SIGN" ? { ...record, approvals } : record;
  });
}

describe("proposeCantonPrivyOrganizationSigners", () => {
  it("creates a key-quorum update intent with the whole end state, after the actor allowed it", async () => {
    const env = await signersSetup();
    const status = await proposeCantonPrivyOrganizationSigners({
      ...env.signers(),
      to: REPLACE_BOB,
      ttlMs: 3 * 24 * HOUR,
    });
    const to = target(env, REPLACE_BOB);
    expect(status).toEqual({
      status: "pending",
      ticket: {
        version: 1,
        kind: "signers",
        walletId: "org-wallet",
        intentId: "intent-1",
        from: env.quorum,
        to,
      },
      intentStatus: "pending",
      expiresAtMs: NOW + 3 * 24 * HOUR,
      approvals: [{ threshold: 2, approved: 0 }],
      signed: 0,
      required: 2,
    });
    expect(env.privy.adapter.createKeyQuorumUpdateIntent).toHaveBeenCalledWith({
      keyQuorumId: "kq-acme",
      threshold: 2,
      userIds: [ALICE, CAROL, DAVE],
      authorizationPublicKeysDer: [],
      expiresAtMs: NOW + 3 * 24 * HOUR,
    });
    expect(env.signersActor).toHaveBeenCalledTimes(1);
    expect(env.signersActor.mock.calls[0]?.[0]).toEqual({
      action: "propose",
      walletId: "org-wallet",
      from: env.quorum,
      to,
    });
  });

  it("adds and removes key members and changes the threshold (the app's key included)", async () => {
    const env = await signersSetup();
    const otherKey = await createAuthorizationKey();
    const to: CantonPrivyOrganizationSigners = {
      threshold: 3,
      userIds: [ALICE, BOB],
      authorizationPublicKeysDer: [
        env.appKey.publicKeyDer,
        otherKey.publicKeyDer,
      ],
    };
    const ticket = await propose(env, to);
    expect(ticket.to).toEqual(target(env, to));
    expect(
      env.privy.adapter.createKeyQuorumUpdateIntent.mock.calls[0]?.[0],
    ).toMatchObject({
      threshold: 3,
      authorizationPublicKeysDer: [
        env.appKey.publicKeyDer,
        otherKey.publicKeyDer,
      ],
    });
  });

  it("refuses invalid input before the actor or Privy is asked", async () => {
    const env = await signersSetup();
    const cases: [string, Record<string, unknown>][] = [
      [
        "no change",
        {
          to: {
            threshold: 2,
            userIds: [ALICE, BOB, CAROL],
            authorizationPublicKeysDer: [],
          },
        },
      ],
      [
        "the same members reordered",
        {
          to: {
            threshold: 2,
            userIds: [CAROL, BOB, ALICE],
            authorizationPublicKeysDer: [],
          },
        },
      ],
      ["threshold 0", { to: { ...REPLACE_BOB, threshold: 0 } }],
      ["threshold above the members", { to: { ...REPLACE_BOB, threshold: 4 } }],
      ["a repeated user", { to: { ...REPLACE_BOB, userIds: [ALICE, ALICE] } }],
      [
        "no members",
        {
          to: {
            threshold: 1,
            userIds: [],
            authorizationPublicKeysDer: [],
          },
        },
      ],
      [
        "a malformed key",
        {
          to: {
            ...REPLACE_BOB,
            authorizationPublicKeysDer: ["not-a-key"],
          },
        },
      ],
      ["an extra field", { to: { ...REPLACE_BOB, displayName: "Acme" } }],
      [
        "another quorum ID",
        { to: { ...REPLACE_BOB, keyQuorumId: "kq-other" } },
      ],
      [
        "a single key at threshold 1",
        {
          to: {
            threshold: 1,
            userIds: [],
            authorizationPublicKeysDer: [env.appKey.publicKeyDer],
          },
        },
      ],
      ["a TTL under a minute", { ttlMs: 59_999 }],
      ["a TTL over 72 hours", { ttlMs: ORGANIZATION_SIGNERS_MAX_TTL_MS + 1 }],
      ["no authorizeActor", { authorizeActor: undefined }],
      [
        "a wallet without keyQuorum",
        { wallet: { ...env.wallet, keyQuorum: undefined } },
      ],
      [
        "an adapter without createKeyQuorumUpdateIntent",
        {
          wallet: {
            ...env.wallet,
            privy: {
              ...env.privy.adapter,
              createKeyQuorumUpdateIntent: undefined,
            },
          },
        },
      ],
    ];
    for (const [label, override] of cases) {
      await expect(
        proposeCantonPrivyOrganizationSigners({
          ...env.signers(),
          to: REPLACE_BOB,
          ttlMs: HOUR,
          ...override,
        } as Parameters<typeof proposeCantonPrivyOrganizationSigners>[0]),
        label,
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.signersActor).not.toHaveBeenCalled();
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(privyWrites(env)).toBe(0);
  });

  it("refuses when Privy does not hold the declaration, before the actor is asked or any intent made", async () => {
    const env = await signersSetup();
    env.privy.setQuorum({ ...env.quorum, threshold: 1 });
    await expect(
      proposeCantonPrivyOrganizationSigners({
        ...env.signers(),
        to: REPLACE_BOB,
        ttlMs: HOUR,
      }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
    expect(env.signersActor).not.toHaveBeenCalled();
    expect(privyWrites(env)).toBe(0);
  });

  it("is denied unless authorizeActor answers exactly true (false, a throw, a truthy value)", async () => {
    const env = await signersSetup();
    for (const answer of [
      () => false,
      () => {
        throw new Error("policy store down: secret-ish detail");
      },
      () => "yes" as unknown as boolean,
      async () => 1 as unknown as boolean,
    ]) {
      env.signersActor.mockImplementationOnce(answer);
      const error: unknown = await proposeCantonPrivyOrganizationSigners({
        ...env.signers(),
        to: REPLACE_BOB,
        ttlMs: HOUR,
      }).catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "MANAGED_POLICY_DENIED",
        phase: "policy",
      });
      expect(String((error as Error).message)).not.toMatch(/secret-ish/u);
      expect((error as CantonPrivyError).cause).toBeUndefined();
    }
    expect(privyWrites(env)).toBe(0);
  });

  it("refuses an intent Privy answers with another change, and rejects it", async () => {
    const env = await signersSetup();
    env.privy.adapter.createKeyQuorumUpdateIntent.mockImplementationOnce(
      async (request) => ({
        intentId: "intent-x",
        intentType: "KEY_QUORUM",
        keyQuorumId: request.keyQuorumId,
        update: {
          threshold: 1,
          userIds: [MALLORY],
          authorizationPublicKeysDer: [],
        },
        status: "pending",
        expiresAtMs: NOW + HOUR,
        createdAtMs: NOW,
        approvals: [],
      }),
    );
    env.privy.addIntent({
      intentId: "intent-x",
      type: "KEY_QUORUM",
      walletId: "kq-acme",
      hashHex: "",
      status: "pending",
      expiresAtMs: NOW + HOUR,
    });
    await expect(
      proposeCantonPrivyOrganizationSigners({
        ...env.signers(),
        to: REPLACE_BOB,
        ttlMs: HOUR,
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    expect(env.privy.adapter.rejectIntent).toHaveBeenCalledWith({
      intentId: "intent-x",
    });
    expect(env.privy.intents.get("intent-x")?.status).toBe("rejected");
  });
});

describe("approving and adopting a signers change", () => {
  it("counts each current signer's approval, adopts the change at the threshold, and supersedes intents opened under the old signers", async () => {
    const env = await signersSetup();
    // Another proposal of the organization, pending under the old signers, and intents opened at Privy directly.
    const transaction = await proposeTransaction(env);
    env.privy.addIntent({
      intentId: "wallet-update-1",
      type: "OTHER",
      privyIntentType: "WALLET",
      walletId: "org-wallet",
      hashHex: "",
      status: "pending",
      expiresAtMs: NOW + HOUR,
    });
    env.privy.addIntent({
      intentId: "policy-update-1",
      type: "OTHER",
      privyIntentType: "POLICY",
      walletId: "policy-1",
      hashHex: "",
      status: "pending",
      expiresAtMs: NOW + HOUR,
    });
    env.privy.addIntent({
      intentId: "unrelated-1",
      type: "OTHER",
      privyIntentType: "WALLET",
      walletId: "another-wallet",
      hashHex: "",
      status: "pending",
      expiresAtMs: NOW + HOUR,
    });
    const ticket = await propose(env);

    const first = await approve(env, ticket, ALICE);
    expect(first).toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    const to = target(env, REPLACE_BOB);
    const second = await approve(env, ticket, BOB);
    expect(second).toEqual({
      status: "executed",
      ticket,
      keyQuorum: to,
      supersededIntentIds: [
        transaction.intentId,
        "wallet-update-1",
        "policy-update-1",
      ],
    });
    expect(env.privy.quorum()).toEqual(to);
    expect(env.privy.intents.get("unrelated-1")?.status).toBe("pending");
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("executed");
    // The approval's token went to the adapter only, and the actor saw the member, never the token.
    expect(env.signersActor.mock.calls.map(([input]) => input)).toEqual(
      expect.arrayContaining([
        {
          action: "approve",
          walletId: "org-wallet",
          from: env.quorum,
          to,
          intentId: ticket.intentId,
          approver: { kind: "user", userId: "bob", credential: "token" }, // without did:privy:
        },
      ]),
    );
    expect(JSON.stringify(env.signersActor.mock.calls)).not.toContain(
      JWTS[BOB],
    );

    // The superseded transaction can never execute: its intent was rejected, so its operation closes.
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        wallet: { ...env.wallet, keyQuorum: to },
        ticket: transaction,
      }),
    ).rejects.toMatchObject({ code: "USER_REJECTED" });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();

    // The app stored `to`: a resume answers executed again and supersedes nothing more.
    env.privy.adapter.rejectIntent.mockClear();
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(to), ticket }),
    ).resolves.toEqual({
      status: "executed",
      ticket,
      keyQuorum: to,
      supersededIntentIds: [],
    });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();

    // Under the new signers, Alice and Dave approve a new transaction, which executes.
    const next = await proposeTransaction(
      env,
      { ...env.wallet, keyQuorum: to },
      "org-cmd-2",
    );
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      wallet: { ...env.wallet, keyQuorum: to },
      ticket: next,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    env.privy.intents.get(next.intentId)?.signers.add(DAVE);
    env.privy.intents.get(next.intentId)!.status = "executed";
    env.privy.intents.get(next.intentId)!.signatureHex =
      `0x${await env.key.signHex(next.prepared.payloadHex)}`;
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        wallet: { ...env.wallet, keyQuorum: to },
        ticket: next,
      }),
    ).resolves.toMatchObject({ status: "executed" });
  });

  it("refuses an approval from a non-member or a member only being added, before the actor or Privy is asked", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    env.signersActor.mockClear();
    for (const userId of [MALLORY, DAVE]) {
      await expect(approve(env, ticket, userId), userId).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket,
        approval: { userId: ALICE, jwt: "not a jwt!" },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(env.signersActor).not.toHaveBeenCalled();
    expect(env.privy.adapter.getIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("refuses an approval the actor denies, before Privy is asked", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    env.signersActor.mockReturnValueOnce(false);
    await expect(approve(env, ticket, ALICE)).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
    });
    expect(env.privy.adapter.getIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("refuses a tampered ticket, a raw-sign intent or a stale declaration with nothing approved", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const transaction = await proposeTransaction(env);
    const tampered: [string, CantonPrivyOrganizationSignersTicket, string][] = [
      [
        "a tampered to",
        { ...ticket, to: { ...ticket.to, threshold: 1 } },
        "SIGNER_PARTY_MISMATCH",
      ],
      [
        "a raw-sign intent",
        { ...ticket, intentId: transaction.intentId },
        "SIGNER_PARTY_MISMATCH",
      ],
      [
        "another quorum",
        {
          ...ticket,
          from: { ...ticket.from, keyQuorumId: "kq-other" },
          to: { ...ticket.to, keyQuorumId: "kq-other" },
        },
        "INVALID_SIGNING_REQUEST",
      ],
      [
        "a from equal to its to",
        { ...ticket, from: ticket.to },
        "INVALID_SIGNING_REQUEST",
      ],
      [
        "an extra field",
        { ...ticket, extra: 1 } as CantonPrivyOrganizationSignersTicket,
        "INVALID_SIGNING_REQUEST",
      ],
    ];
    for (const [label, bad, code] of tampered) {
      await expect(approve(env, bad, ALICE), label).rejects.toMatchObject({
        code,
      });
    }
    // The declaration moved on (neither from nor to): no Privy call at all.
    env.privy.adapter.getIntent.mockClear();
    await expect(
      approve(env, ticket, ALICE, { ...env.quorum, threshold: 3 }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(env.privy.adapter.getIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(ticket.intentId)?.signers.size).toBe(0);
  });

  it("refuses an approval for a ticket of another wallet", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await expect(
      approve(env, { ...ticket, walletId: "another-wallet" }, ALICE),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("counts the app's key as one approval only when it is a member of from", async () => {
    const member = await signersSetup({ appKeyMember: true });
    const ticket = await propose(member, {
      threshold: 2,
      userIds: [ALICE, BOB],
      authorizationPublicKeysDer: [member.appKey.publicKeyDer],
    });
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...member.signers(),
        ticket,
        approval: { authorizationKey: true },
      }),
    ).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    expect(member.signersActor).toHaveBeenLastCalledWith(
      expect.objectContaining({ approver: { kind: "authorization-key" } }),
      {},
    );
    expect(member.privy.adapter.authorizeIntent).toHaveBeenCalledWith({
      intentId: ticket.intentId,
      authorizationKeyRef: member.appKey.keyRef,
    });

    const outsider = await signersSetup();
    const other = await propose(outsider);
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...outsider.signers(),
        ticket: other,
        approval: { authorizationKey: true },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(outsider.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("answers the status of an intent that is no longer pending without approving", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await env.privy.adapter.rejectIntent({ intentId: ticket.intentId });
    await expect(approve(env, ticket, ALICE)).rejects.toMatchObject({
      code: "USER_REJECTED",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });
});

describe("whose approval Privy counted", () => {
  it("refuses a relay under the name of a member who already approved, before Privy counts it", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await approve(env, ticket, ALICE);
    env.privy.adapter.authorizeIntent.mockClear();
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket,
        // Alice approved already: her own token again is refused (a member approves once).
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("refuses a member relaying another member's token under their own userId, before the actor hook or Privy is asked", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    env.signersActor.mockClear();
    env.privy.adapter.authorizeIntent.mockClear();
    const refused: unknown = await approveCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
      approval: { userId: ALICE, jwt: JWTS[BOB] as string },
    }).catch((error: unknown) => error);
    expect(refused).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(JSON.stringify(refused) + String(refused)).not.toContain(JWTS[BOB]);
    expect(env.signersActor).not.toHaveBeenCalled();
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("counts a signature approval as its named member's, telling the actor hook the member and the credential", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const timestamp = env.now();
    const signature = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
    // A signature approval names its member: one that does not is refused before anything is asked.
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket,
        approval: { signature, timestamp } as never,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    env.signersActor.mockClear();
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket,
        // Named without did:privy:, as Privy writes it in an intent.
        approval: { userId: "bob", signature, timestamp },
      }),
    ).resolves.toMatchObject({ status: "pending" });
    expect(env.signersActor.mock.calls[0]?.[0]).toMatchObject({
      action: "approve",
      approver: { kind: "user", userId: "bob", credential: "signature" },
    });
    expect(JSON.stringify(env.signersActor.mock.calls)).not.toContain(
      signature,
    );
  });

  it("rejects a pending change whose signature approval Privy counted as another member's", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const timestamp = env.now();
    // Alice is named, but the signature is Bob's.
    const bobs = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
    const error: unknown = await approveCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
      approval: { userId: ALICE, signature: bobs, timestamp },
    }).catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      category: "not-allowed",
      phase: "wallet",
      outcome: "not-submitted",
      safeContext: {
        intentId: ticket.intentId,
        intentStatus: "rejected",
        rejected: true,
      },
    });
    expect(JSON.stringify(error) + String(error)).not.toContain(bobs);
    expect(
      JSON.stringify((error as { safeContext: unknown }).safeContext),
    ).not.toMatch(/alice|bob/u);
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("rejected");
    expect(env.privy.quorum()).toEqual(env.quorum);
  });

  it("still refuses when the reject fails, and reports the change still pending", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const timestamp = env.now();
    env.privy.adapter.rejectIntent.mockRejectedValueOnce(new Error("503"));
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket,
        approval: {
          userId: ALICE,
          signature: fakeApprovalSignature(BOB, ticket.intentId, timestamp),
          timestamp,
        },
      }),
    ).rejects.toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "unknown",
      safeContext: { intentStatus: "pending", rejected: false },
    });
    // The misattributed approval is still counted at Privy: a later correct approval through this process is not
    // counted on top of it. The reject is tried again, and this time it lands.
    const counted = env.privy.adapter.authorizeIntent.mock.calls.length;
    await expect(approve(env, ticket, CAROL)).rejects.toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { intentStatus: "rejected", rejected: true },
    });
    expect(env.privy.adapter.authorizeIntent.mock.calls.length).toBe(counted);
    expect(env.privy.quorum()).toEqual(env.quorum);
  });

  it("refuses a misattributed signature that would meet the threshold before Privy counts it: nothing applied", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await approve(env, ticket, ALICE);
    const timestamp = env.now();
    const bobs = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
    env.privy.adapter.authorizeIntent.mockClear();
    // Carol is named, but Bob's signature would meet the threshold: Privy would apply the change itself, so it is
    // never relayed.
    const error: unknown = await approveCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
      approval: { userId: CAROL, signature: bobs, timestamp },
    }).catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(JSON.stringify(error) + String(error)).not.toContain(bobs);
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("pending");
    expect(env.privy.quorum()).toEqual(env.quorum);
  });
});

describe("a signature approval that could apply the change", () => {
  /** A member's own signature approval of the ticket's intent, made now. */
  function signatureOf(
    env: SignersEnv,
    ticket: CantonPrivyOrganizationSignersTicket,
    userId: string,
    named: string = userId,
  ) {
    const timestamp = env.now();
    return approveCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
      approval: {
        userId: named,
        signature: fakeApprovalSignature(userId, ticket.intentId, timestamp),
        timestamp,
      },
    });
  }

  it("refuses a final signature approval before any authorize call; the same member's token approval then applies it", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await approve(env, ticket, ALICE);
    env.privy.adapter.authorizeIntent.mockClear();
    env.signersActor.mockClear();
    // Carol's own signature, named without did:privy: (as Privy lists her): Alice's approval, counted canonically
    // against the declared did:privy: IDs, makes it the one that meets 2 of 3.
    const error: unknown = await signatureOf(env, ticket, CAROL, "carol").catch(
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      category: "invalid-input",
      phase: "input",
      outcome: "not-submitted",
      safeContext: { intentId: ticket.intentId },
    });
    expect(String((error as Error).message)).toContain(
      "token or authorization-key approval",
    );
    expect(
      JSON.stringify((error as { safeContext: unknown }).safeContext),
    ).not.toMatch(/alice|carol/u);
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("pending");
    expect(env.privy.quorum()).toEqual(env.quorum);
    // The actor allowed the approval; the refusal is the SDK's, before Privy.
    expect(env.signersActor).toHaveBeenCalledTimes(1);

    await expect(approve(env, ticket, CAROL)).resolves.toMatchObject({
      status: "executed",
      keyQuorum: target(env, REPLACE_BOB),
    });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
  });

  it("relays a signature approval that cannot meet the threshold, attributed after Privy counted it", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await expect(signatureOf(env, ticket, ALICE)).resolves.toMatchObject({
      status: "pending",
      signed: 1,
      required: 2,
    });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
    expect(env.privy.adapter.authorizeIntent.mock.calls[0]?.[0]).toHaveProperty(
      "signature",
    );
    // Bob's signature would now be final: refused. His token applies the change.
    await expect(signatureOf(env, ticket, BOB)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
    await expect(approve(env, ticket, BOB)).resolves.toMatchObject({
      status: "executed",
    });
  });

  it("counts against the current threshold: 3 of 3 relays two signatures and needs a token for the third", async () => {
    const env = await signersSetup({ threshold: 3 });
    const ticket = await propose(env);
    await expect(signatureOf(env, ticket, ALICE)).resolves.toMatchObject({
      status: "pending",
      signed: 1,
      required: 3,
    });
    await expect(signatureOf(env, ticket, BOB)).resolves.toMatchObject({
      status: "pending",
      signed: 2,
    });
    await expect(signatureOf(env, ticket, CAROL)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(2);
    await expect(approve(env, ticket, CAROL)).resolves.toMatchObject({
      status: "executed",
    });
  });

  it("counts members who signed through a nested quorum, and never a non-member", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    // Privy lists the owner quorum and a nested quorum: Alice approved through the nested one.
    const reportNested = (
      signedUserIds: readonly string[],
      threshold: number,
    ) => {
      const real = env.privy.adapter.getIntent.getMockImplementation()!;
      env.privy.adapter.getIntent.mockImplementation(async (input) => {
        const record = await real(input);
        return record.intentType === "KEY_QUORUM"
          ? {
              ...record,
              approvals: [
                ...record.approvals,
                {
                  keyQuorumId: "kq-nested",
                  threshold,
                  approved: signedUserIds.length,
                  signedUserIds,
                  signedAuthorizationPublicKeysDer: [],
                },
              ],
            }
          : record;
      });
      return () => env.privy.adapter.getIntent.mockImplementation(real);
    };
    let restore = reportNested(["alice"], 2);
    await expect(signatureOf(env, ticket, BOB)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    restore();
    // A non-member's approval in a nested quorum Privy reports far from its threshold counts for nothing.
    restore = reportNested(["mallory"], 3);
    await expect(signatureOf(env, ticket, BOB)).resolves.toMatchObject({
      status: "pending",
    });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
    restore();
  });

  it("treats an approval count it cannot determine as final", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const real = env.privy.adapter.getIntent.getMockImplementation()!;
    // Privy reports one more approval than the members who signed (someone the SDK cannot count): one more may meet it.
    env.privy.adapter.getIntent.mockImplementation(async (input) => {
      const record = await real(input);
      return record.intentType === "KEY_QUORUM"
        ? {
            ...record,
            approvals: record.approvals.map((entry) => ({
              ...entry,
              approved: entry.approved + 1,
            })),
          }
        : record;
    });
    await expect(signatureOf(env, ticket, ALICE)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("lets the app's key make the final approval", async () => {
    const env = await signersSetup({ appKeyMember: true });
    // Members Alice, Bob, Carol and the app's key, threshold 2.
    const ticket = await propose(env, {
      threshold: 2,
      userIds: [ALICE, BOB, DAVE],
      authorizationPublicKeysDer: env.quorum.authorizationPublicKeysDer,
    });
    await expect(signatureOf(env, ticket, ALICE)).resolves.toMatchObject({
      status: "pending",
    });
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket,
        approval: { authorizationKey: true },
      }),
    ).resolves.toMatchObject({ status: "executed" });
  });
});

/** An `authorizeIntent` that waits for `release()` before Privy counts the approval, as a slow request does. */
function slowAuthorize(env: OrganizationEnv) {
  const original = env.privy.adapter.authorizeIntent.getMockImplementation()!;
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let input: unknown;
  env.privy.adapter.authorizeIntent.mockImplementationOnce(async (given) => {
    input = given;
    await gate;
    return original(given);
  });
  return { release, input: () => input };
}

/** Whether `promise` settled within a few event-loop turns. */
async function settledSoon(promise: Promise<unknown>): Promise<boolean> {
  let done = false;
  void promise.then(
    () => {
      done = true;
    },
    () => {
      done = true;
    },
  );
  await new Promise((resolve) => setTimeout(resolve, 20));
  return done;
}

describe("a signature approval whose answer is lost", () => {
  /**
   * Privy counts the approval, then the answer is lost: `after` runs once Privy counted it (an abort, a failing read),
   * and the call fails as `failure` says.
   */
  function loseAnswer(
    env: SignersEnv,
    failure: "lost" | "unparsable" | "abort",
    after: () => void = () => undefined,
    controller?: AbortController,
  ) {
    const real = env.privy.adapter.authorizeIntent.getMockImplementation()!;
    env.privy.adapter.authorizeIntent.mockImplementationOnce(
      async (request) => {
        const counted = await real(request);
        after();
        if (failure === "unparsable") {
          return { ...counted, status: "nonsense" } as never;
        }
        if (failure === "abort") {
          // The caller aborts while the request is still in flight; it settles (counted) a moment later.
          controller!.abort();
          await new Promise((resolve) => setTimeout(resolve, 5));
          return counted;
        }
        throw new Error("socket hang up");
      },
    );
  }

  function signed(env: SignersEnv, intentId: string): readonly string[] {
    return [...(env.privy.intents.get(intentId)?.signers ?? [])];
  }

  for (const failure of ["lost", "unparsable", "abort"] as const) {
    it(`reads the intent again and refuses another member's signature Privy counted (${failure})`, async () => {
      const env = await signersSetup();
      const ticket = await propose(env);
      const timestamp = env.now();
      // Alice is named, but the signature is Bob's.
      const bobs = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
      const controller = new AbortController();
      loseAnswer(env, failure, undefined, controller);
      const error: unknown = await approveCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket,
        approval: { userId: ALICE, signature: bobs, timestamp },
        ...(failure === "abort" ? { signal: controller.signal } : {}),
      }).catch((caught: unknown) => caught);
      if (failure === "abort") {
        // The abort is thrown at once; the attribution runs once the request settled, in the background.
        expect(error).toMatchObject({
          code: "SIGNING_ABORTED",
          outcome: "unknown",
        });
        await vi.waitFor(() =>
          expect(env.privy.intents.get(ticket.intentId)?.status).toBe(
            "rejected",
          ),
        );
      } else {
        expect(error).toMatchObject({
          code: "APPROVAL_ATTRIBUTION_MISMATCH",
          phase: "wallet",
          outcome: "not-submitted",
          safeContext: {
            intentId: ticket.intentId,
            intentStatus: "rejected",
            rejected: true,
          },
        });
        expect(
          JSON.stringify((error as { safeContext: unknown }).safeContext),
        ).not.toMatch(/alice|bob/u);
      }
      expect(JSON.stringify(error) + String(error)).not.toContain(bobs);
      // Read again and rejected detached from the caller's (aborted) signal.
      expect(
        env.privy.adapter.getIntent.mock.calls.at(-1)?.[0],
      ).not.toHaveProperty("signal");
      expect(env.privy.adapter.rejectIntent.mock.calls.at(-1)?.[0]).toEqual({
        intentId: ticket.intentId,
      });
      expect(env.privy.intents.get(ticket.intentId)?.status).toBe("rejected");
      // A later approval of the named member can never meet the threshold on top of Bob's.
      await expect(approve(env, ticket, ALICE)).rejects.toMatchObject({
        code: "USER_REJECTED",
      });
      expect(env.privy.quorum()).toEqual(env.quorum);
    });
  }

  it("throws the lost answer (outcome unknown) when Privy counted the named member, and the change goes on", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const timestamp = env.now();
    loseAnswer(env, "lost");
    await expect(
      approveCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket,
        approval: {
          userId: ALICE,
          signature: fakeApprovalSignature(ALICE, ticket.intentId, timestamp),
          timestamp,
        },
      }),
    ).rejects.toMatchObject({ code: "PRIVY_UNAVAILABLE", outcome: "unknown" });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    expect(signed(env, ticket.intentId)).toEqual([ALICE]);
    await expect(approve(env, ticket, CAROL)).resolves.toMatchObject({
      status: "executed",
    });
  });

  it("refuses with an unknown outcome when the intent cannot be read again, and attributes it before the next approval", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const timestamp = env.now();
    const bobs = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
    loseAnswer(env, "lost", () => {
      env.privy.adapter.getIntent.mockRejectedValueOnce(new Error("503"));
    });
    const error: unknown = await approveCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
      approval: { userId: ALICE, signature: bobs, timestamp },
    }).catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      outcome: "unknown",
    });
    expect(JSON.stringify(error) + String(error)).not.toContain(bobs);
    // Bob's signature is counted at Privy and unattributed: the named member's own approval is not counted on top of it.
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("pending");
    const counted = env.privy.adapter.authorizeIntent.mock.calls.length;
    const refused: unknown = await approve(env, ticket, ALICE).catch(
      (caught: unknown) => caught,
    );
    expect(refused).toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { intentStatus: "rejected", rejected: true },
    });
    expect(JSON.stringify(refused) + String(refused)).not.toContain(
      JWTS[ALICE],
    );
    expect(env.privy.adapter.authorizeIntent.mock.calls.length).toBe(counted);
    expect(env.privy.quorum()).toEqual(env.quorum);
  });

  it("lets the next approval through once the unread approval turns out to be the named member's, or nobody's", async () => {
    for (const signer of [ALICE, undefined]) {
      const env = await signersSetup();
      const ticket = await propose(env);
      const timestamp = env.now();
      const real = env.privy.adapter.authorizeIntent.getMockImplementation()!;
      env.privy.adapter.authorizeIntent.mockImplementationOnce(
        async (request) => {
          if (signer !== undefined) await real(request);
          env.privy.adapter.getIntent.mockRejectedValueOnce(new Error("503"));
          throw new Error("socket hang up");
        },
      );
      await expect(
        approveCantonPrivyOrganizationSigners({
          ...env.signers(),
          ticket,
          approval: {
            userId: ALICE,
            signature: fakeApprovalSignature(ALICE, ticket.intentId, timestamp),
            timestamp,
          },
        }),
      ).rejects.toMatchObject({ outcome: "unknown" });
      const next = signer === undefined ? ALICE : CAROL;
      await expect(approve(env, ticket, next)).resolves.toMatchObject({
        status: signer === undefined ? "pending" : "executed",
      });
      expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    }
  });
});

describe("a signature approval aborted while its request is in flight", () => {
  it("keeps the next approval waiting until the request settled and was attributed: a misattributed signature is refused, nothing applied", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const timestamp = env.now();
    // Alice is named, but the signature is Bob's; the request is slow to reach Privy.
    const bobs = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
    const slow = slowAuthorize(env);
    const controller = new AbortController();
    const approving = approveCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
      approval: { userId: ALICE, signature: bobs, timestamp },
      signal: controller.signal,
    });
    await vi.waitFor(() => expect(slow.input()).toBeDefined());
    // An attributed signature approval's request is never given the caller's signal.
    expect(slow.input()).not.toHaveProperty("signal");
    controller.abort();
    await expect(approving).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      outcome: "unknown",
    });
    // Carol's token approval in the same process waits: it is not counted while Bob's request may still count.
    const calls = env.privy.adapter.authorizeIntent.mock.calls.length;
    const carols = approve(env, ticket, CAROL);
    expect(await settledSoon(carols)).toBe(false);
    expect(env.privy.adapter.authorizeIntent.mock.calls.length).toBe(calls);
    // Privy counts Bob (named as Alice): the mismatch is found, the change rejected, and Carol's approval finds it so.
    slow.release();
    await expect(carols).rejects.toMatchObject({ code: "USER_REJECTED" });
    expect(env.privy.adapter.rejectIntent.mock.calls.at(-1)?.[0]).toEqual({
      intentId: ticket.intentId,
    });
    const intent = env.privy.intents.get(ticket.intentId);
    expect(intent?.status).toBe("rejected");
    expect(intent?.signers.has(CAROL)).toBe(false);
    expect(env.privy.quorum()).toEqual(env.quorum);
  });

  it("lets the next approval through once the aborted request counted exactly the named member", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const timestamp = env.now();
    const slow = slowAuthorize(env);
    const controller = new AbortController();
    const approving = approveCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
      approval: {
        userId: ALICE,
        signature: fakeApprovalSignature(ALICE, ticket.intentId, timestamp),
        timestamp,
      },
      signal: controller.signal,
    });
    await vi.waitFor(() => expect(slow.input()).toBeDefined());
    controller.abort();
    await expect(approving).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    const carols = approve(env, ticket, CAROL);
    expect(await settledSoon(carols)).toBe(false);
    slow.release();
    await expect(carols).resolves.toMatchObject({
      status: "executed",
      keyQuorum: target(env, REPLACE_BOB),
    });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });

  it("releases the barrier once Privy can no longer count the signature, when the request never settles", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const timestamp = env.now();
    let input: unknown;
    env.privy.adapter.authorizeIntent.mockImplementationOnce((given) => {
      input = given;
      return new Promise<never>(() => undefined);
    });
    const controller = new AbortController();
    const approving = approveCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
      approval: {
        userId: ALICE,
        signature: fakeApprovalSignature(ALICE, ticket.intentId, timestamp),
        timestamp,
      },
      signal: controller.signal,
    });
    await vi.waitFor(() => expect(input).toBeDefined());
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      controller.abort();
      await expect(approving).rejects.toMatchObject({
        code: "SIGNING_ABORTED",
      });
      let done = false;
      const carols = approve(env, ticket, CAROL).finally(() => {
        done = true;
      });
      // Privy's 5-minute window from the signature's timestamp, plus a minute of skew: still held just before it.
      await vi.advanceTimersByTimeAsync(6 * 60_000 - 1_000);
      expect(done).toBe(false);
      await vi.advanceTimersByTimeAsync(2_000);
      await expect(carols).resolves.toMatchObject({
        status: "pending",
        signed: 1,
      });
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("resumeCantonPrivyOrganizationSigners", () => {
  /** Approves the change at Privy directly (as members could in Privy's dashboard). */
  async function executeAtPrivy(
    env: SignersEnv,
    ticket: CantonPrivyOrganizationSignersTicket,
  ) {
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent({
        intentId: ticket.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    env.privy.adapter.authorizeIntent.mockClear();
  }

  it("is pending while the intent is, and refuses a pending intent once the declaration is already to", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).resolves.toMatchObject({ status: "pending", intentStatus: "pending" });
    await expect(
      resumeCantonPrivyOrganizationSigners({
        ...env.signers(ticket.to),
        ticket,
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });

  it("refuses a resume the actor denies, before Privy is asked", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    env.signersActor.mockReturnValueOnce(false);
    env.privy.adapter.getIntent.mockClear();
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(env.privy.adapter.getIntent).not.toHaveBeenCalled();
  });

  it("maps an intent that ended unapplied to its code, leaving the signers unchanged", async () => {
    for (const [status, code] of [
      ["rejected", "USER_REJECTED"],
      ["expired", "SIGNING_REQUEST_EXPIRED"],
      ["failed", "PRIVY_SIGNING_FAILED"],
      ["dismissed", "PRIVY_SIGNING_FAILED"],
    ] as const) {
      const env = await signersSetup();
      const ticket = await propose(env);
      env.privy.intents.get(ticket.intentId)!.status = status;
      await expect(
        resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
        status,
      ).rejects.toMatchObject({
        code,
        safeContext: { intentId: ticket.intentId },
      });
      expect(env.privy.quorum()).toEqual(env.quorum);
      expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    }
  });

  it("adopts a change executed at Privy (the response lost), and is idempotent once stored", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await executeAtPrivy(env, ticket);
    const status = await resumeCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket,
    });
    expect(status).toMatchObject({ status: "executed", keyQuorum: ticket.to });
    await expect(
      resumeCantonPrivyOrganizationSigners({
        ...env.signers(ticket.to),
        ticket,
      }),
    ).resolves.toMatchObject({ status: "executed", supersededIntentIds: [] });
  });

  it("refuses an executed intent without a successful update, adopting nothing", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await executeAtPrivy(env, ticket);
    env.privy.intents.get(ticket.intentId)!.actionStatusCode = 500;
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({ code: "PRIVY_INVALID_RESPONSE" });
    expect(env.privy.adapter.listIntents).not.toHaveBeenCalled();
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });

  it("reads Privy still holding from as lagging (retryable), and adopts once it holds to", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await executeAtPrivy(env, ticket);
    env.privy.setQuorum(env.quorum);
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      retryable: true,
    });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    env.privy.setQuorum(ticket.to);
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).resolves.toMatchObject({ status: "executed" });
  });

  it("never adopts a wallet owned by neither from nor to", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await executeAtPrivy(env, ticket);
    env.privy.setQuorum({ ...ticket.to, userIds: [ALICE, MALLORY, DAVE] });
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      safeContext: { intentId: ticket.intentId },
    });
    expect(env.privy.adapter.listIntents).not.toHaveBeenCalled();
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });

  it("an outage while superseding leaves the change unadopted (PRIVY_UNAVAILABLE); a later resume adopts it", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await executeAtPrivy(env, ticket);
    env.privy.adapter.listIntents.mockRejectedValueOnce(
      new Error("503 privy down"),
    );
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({ code: "PRIVY_UNAVAILABLE", retryable: true });
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).resolves.toMatchObject({ status: "executed" });
  });

  it("supersedes past a rejection Privy refuses, whether the intent ended meanwhile or stays pending (cleanup, not the guarantee)", async () => {
    const env = await signersSetup();
    const transaction = await proposeTransaction(env);
    const ticket = await propose(env);
    await executeAtPrivy(env, ticket);
    // The transaction's intent expired between the listing and the rejection: Privy refuses to reject it.
    env.privy.adapter.rejectIntent.mockImplementationOnce(async () => {
      env.privy.intents.get(transaction.intentId)!.status = "expired";
      throw new Error("400 intent is not pending");
    });
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).resolves.toMatchObject({ status: "executed", supersededIntentIds: [] });

    const again = await signersSetup();
    const pendingTransaction = await proposeTransaction(again);
    const second = await propose(again);
    await executeAtPrivy(again, second);
    again.privy.adapter.rejectIntent.mockRejectedValueOnce(
      new Error("500 privy failed"),
    );
    // A reject Privy fails is tolerated: the adoption goes ahead, the intent stays pending at Privy and is not reported
    // superseded; its operation can still never execute (the backend's signers digest), and the sweep closes it.
    await expect(
      resumeCantonPrivyOrganizationSigners({
        ...again.signers(),
        ticket: second,
      }),
    ).resolves.toMatchObject({ status: "executed", supersededIntentIds: [] });
    expect(again.privy.intents.get(pendingTransaction.intentId)?.status).toBe(
      "pending",
    );
  });

  it("refuses a listing that answers another resource", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await executeAtPrivy(env, ticket);
    env.privy.adapter.listIntents.mockResolvedValueOnce([
      {
        intentId: "elsewhere",
        intentType: "OTHER",
        privyIntentType: "WALLET",
        resourceId: "another-wallet",
        status: "pending",
        expiresAtMs: NOW + HOUR,
        createdAtMs: NOW,
      },
    ]);
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({ code: "PRIVY_INVALID_RESPONSE" });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });
});

describe("rejectCantonPrivyOrganizationSigners", () => {
  it("rejects a pending change at Privy after the actor allowed it", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await rejectCantonPrivyOrganizationSigners({ ...env.signers(), ticket });
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("rejected");
    expect(env.signersActor).toHaveBeenLastCalledWith(
      expect.objectContaining({ action: "reject", intentId: ticket.intentId }),
      {},
    );
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({ code: "USER_REJECTED" });
  });

  it("refuses when the actor denies, with nothing rejected", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    env.signersActor.mockResolvedValueOnce(false);
    await expect(
      rejectCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("pending");
  });

  it("refuses an executed change (resume it to adopt) and any other end", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    env.privy.intents.get(ticket.intentId)!.status = "executed";
    await expect(
      rejectCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      message: expect.stringMatching(/resume/u),
    });
    env.privy.intents.get(ticket.intentId)!.status = "expired";
    await expect(
      rejectCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });

  it("still rejects a stale proposal once the declaration moved on", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await rejectCantonPrivyOrganizationSigners({
      ...env.signers({ ...env.quorum, threshold: 3 }),
      ticket,
    });
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("rejected");
  });

  it("refuses a ticket whose intent is not its change, with nothing rejected", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await expect(
      rejectCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket: { ...ticket, to: { ...ticket.to, threshold: 3 } },
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });
});

describe("intents opened under the old signers", () => {
  it("never executes an intent the old signers approved once the declaration changed (a removed member's approval)", async () => {
    const env = await signersSetup();
    const transaction = await proposeTransaction(env);
    // Alice and Bob approve the transaction at Privy directly; it is signed, but the app has not resumed it.
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent({
        intentId: transaction.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    expect(env.privy.intents.get(transaction.intentId)?.status).toBe(
      "executed",
    );
    // Bob is replaced by Dave.
    const ticket = await propose(env);
    await approve(env, ticket, ALICE);
    await expect(approve(env, ticket, CAROL)).resolves.toMatchObject({
      status: "executed",
      supersededIntentIds: [],
    });
    const to = target(env, REPLACE_BOB);
    // Of the current signers only Alice approved: below the threshold of 2, so it is never submitted. The backend
    // closed the operation first (its claim was the first), which is what lets the answer say nothing was submitted.
    const resume = () =>
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        wallet: { ...env.wallet, keyQuorum: to },
        ticket: transaction,
      });
    await expect(resume()).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      message: expect.stringContaining("nothing was submitted") as unknown,
      safeContext: { operationId: transaction.prepared.operationId },
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(
      env.authorizeActor.mock.calls.some(
        ([input]) => input.action === "execute",
      ),
    ).toBe(false);
    // Closed: a second resume is the backend's -32002, never a submission.
    await expect(resume()).rejects.toMatchObject({ code: -32002 });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("an intent that executed on the ledger before the signers change (its answer lost) resumes as outcome unknown, never 'propose it again'", async () => {
    // A shared store without the optional isClaimed: the resume's inspect cannot tell the operation was claimed.
    const store = createInMemoryCantonPrivyReplayStore();
    const env = await signersSetup({
      replayStore: { claim: (input) => store.claim(input) },
    });
    const transaction = await proposeTransaction(env);
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket: transaction,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    // Bob's approval executes it on the ledger; the app never records the answer.
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(BOB),
      ticket: transaction,
      approval: { userId: BOB, jwt: JWTS[BOB] as string },
    });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    const to = await replaceBob(env);
    // Of the current signers only Alice approved it, but it was submitted: -32002, so the app does not propose (and
    // pay) it again.
    const error = await resumeCantonPrivyOrganizationTransaction({
      ...env.base("job"),
      wallet: { ...env.wallet, keyQuorum: to },
      ticket: transaction,
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CantonProviderError);
    expect(error).toMatchObject({ code: -32002 });
    expect(String((error as Error).message)).not.toMatch(/nothing was/u);
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("an organization party approved by the old signers is never allocated after the change (the SDK's own check)", async () => {
    const env = await signersSetup();
    const party = await proposeParty(env);
    await authorizeAtPrivy(env, party.intentId, [ALICE, BOB]);
    expect(env.privy.intents.get(party.intentId)?.status).toBe("executed");
    const to = await replaceBob(env);
    // The backend's app has not recorded the change yet: only the SDK's count of the approvals refuses it.
    env.declare(env.quorum);
    env.authorizeActor.mockClear();
    const resume = () =>
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job"),
        wallet: { ...env.wallet, keyQuorum: to },
        ticket: party,
      });
    await expect(resume()).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      message: expect.stringContaining("nothing was allocated") as unknown,
      safeContext: { operationId: party.prepared.operationId },
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
    expect(
      env.authorizeActor.mock.calls.map(([input]) => input.action),
    ).toEqual(expect.not.arrayContaining(["execute"]));
    expect(env.authorizeActor).toHaveBeenCalledWith(
      expect.objectContaining({ action: "close", kind: "party" }),
    );
    await expect(resume()).rejects.toMatchObject({ code: -32002 });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("an organization party approved by the old signers is never allocated once the backend's app recorded the change", async () => {
    const env = await signersSetup();
    const party = await proposeParty(env);
    await authorizeAtPrivy(env, party.intentId, [ALICE, BOB]);
    const to = await replaceBob(env);
    // Even an approval the SDK would count (Privy reporting the new signers) is refused by the backend's own record
    // of the signers it was proposed under.
    reportApprovals(env, [
      {
        threshold: 2,
        approved: 2,
        keyQuorumId: "kq-acme",
        signedUserIds: [ALICE, DAVE],
        signedAuthorizationPublicKeysDer: [],
      },
    ]);
    await expect(
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job"),
        wallet: { ...env.wallet, keyQuorum: to },
        ticket: party,
      }),
    ).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      safeContext: { operationId: party.prepared.operationId },
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses an executed party proposal whose approvals name nobody", async () => {
    const env = await signersSetup();
    const party = await proposeParty(env);
    await authorizeAtPrivy(env, party.intentId, [ALICE, BOB]);
    reportApprovals(env, [
      {
        threshold: 2,
        approved: 2,
        signedUserIds: [],
        signedAuthorizationPublicKeysDer: [],
      },
    ]);
    await expect(
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job"),
        ticket: party,
      }),
    ).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      safeContext: { operationId: party.prepared.operationId },
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses an intent whose adapter answer leaves out who approved (PRIVY_INVALID_RESPONSE), with nothing closed or submitted", async () => {
    const env = await signersSetup();
    const transaction = await proposeTransaction(env);
    await authorizeAtPrivy(env, transaction.intentId, [ALICE, BOB]);
    const real = env.privy.adapter.getIntent.getMockImplementation()!;
    env.privy.adapter.getIntent.mockImplementation(async (input) => {
      const { approvals: _approvals, ...record } = (await real(
        input,
      )) as Extract<PrivyIntentRecord, { intentType: "RAW_SIGN" }>;
      return record as unknown as PrivyIntentRecord;
    });
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: transaction,
      }),
    ).rejects.toMatchObject({ code: "PRIVY_INVALID_RESPONSE" });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    // Nothing was closed: with a well-formed answer, it executes.
    env.privy.adapter.getIntent.mockImplementation(real);
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: transaction,
      }),
    ).resolves.toMatchObject({ status: "executed" });
  });

  it("refuses an executed intent whose approvals name nobody", async () => {
    const env = await signersSetup();
    const transaction = await proposeTransaction(env);
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent({
        intentId: transaction.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    const real = env.privy.adapter.getIntent.getMockImplementation()!;
    env.privy.adapter.getIntent.mockImplementation(async (input) => {
      const record = await real(input);
      return record.intentType === "RAW_SIGN"
        ? {
            ...record,
            approvals: [
              {
                threshold: 2,
                approved: 2,
                signedUserIds: [],
                signedAuthorizationPublicKeysDer: [],
              },
            ],
          }
        : record;
    });
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: transaction,
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("executes an intent one of the wallet's additional signers approved", async () => {
    const env = await signersSetup();
    env.privy.setAdditionalSigners(["kq-delegate"]);
    const wallet = { ...env.wallet, additionalSignerIds: ["kq-delegate"] };
    const transaction = await proposeTransaction(env, wallet);
    const stored = env.privy.intents.get(transaction.intentId)!;
    stored.status = "executed";
    stored.signatureHex = `0x${await env.key.signHex(transaction.prepared.payloadHex)}`;
    const real = env.privy.adapter.getIntent.getMockImplementation()!;
    env.privy.adapter.getIntent.mockImplementation(async (input) => {
      const record = await real(input);
      return record.intentType === "RAW_SIGN"
        ? {
            ...record,
            approvals: [
              {
                threshold: 1,
                approved: 1,
                keyQuorumId: "kq-delegate",
                signedUserIds: ["did:privy:delegate"],
                signedAuthorizationPublicKeysDer: [],
              },
            ],
          }
        : record;
    });
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        wallet,
        ticket: transaction,
      }),
    ).resolves.toMatchObject({ status: "executed" });
  });

  it("refuses an additional signer below its own threshold when the owner quorum did not approve", async () => {
    const env = await signersSetup();
    env.privy.setAdditionalSigners(["kq-delegate"]);
    const wallet = { ...env.wallet, additionalSignerIds: ["kq-delegate"] };
    const transaction = await proposeTransaction(env, wallet);
    const stored = env.privy.intents.get(transaction.intentId)!;
    stored.status = "executed";
    stored.signatureHex = `0x${await env.key.signHex(transaction.prepared.payloadHex)}`;
    reportApprovals(env, [
      {
        threshold: 2,
        approved: 1,
        keyQuorumId: "kq-delegate",
        signedUserIds: ["did:privy:delegate"],
        signedAuthorizationPublicKeysDer: [],
      },
      {
        threshold: 2,
        approved: 0,
        keyQuorumId: "kq-acme",
        signedUserIds: [],
        signedAuthorizationPublicKeysDer: [],
      },
    ]);
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        wallet,
        ticket: transaction,
      }),
    ).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      safeContext: { operationId: transaction.prepared.operationId },
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });
});

describe("superseding on adoption", () => {
  it("a resume with a stale declaration never rejects a proposal opened under the new signers", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await approve(env, ticket, ALICE);
    await approve(env, ticket, CAROL);
    const to = target(env, REPLACE_BOB);
    // The app committed `to`; a minute later the members open a new proposal under it.
    env.advance(60_000);
    const fresh = await proposeTransaction(
      env,
      { ...env.wallet, keyQuorum: to },
      "org-cmd-new",
    );
    // An instance that read the organization before the commit (still `from`) resumes the executed change.
    env.privy.adapter.rejectIntent.mockClear();
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).resolves.toMatchObject({ status: "executed", supersededIntentIds: [] });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(fresh.intentId)?.status).toBe("pending");
  });

  it("supersedes every pending intent when Privy does not say when the change executed (the safe side)", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    await approve(env, ticket, ALICE);
    await approve(env, ticket, CAROL);
    const to = target(env, REPLACE_BOB);
    env.advance(60_000);
    const fresh = await proposeTransaction(
      env,
      { ...env.wallet, keyQuorum: to },
      "org-cmd-new",
    );
    const real = env.privy.adapter.getIntent.getMockImplementation()!;
    env.privy.adapter.getIntent.mockImplementation(async (input) => {
      const record = await real(input);
      if (record.intentType !== "KEY_QUORUM") return record;
      const { executedAtMs: _executedAtMs, ...rest } = record;
      return rest;
    });
    await expect(
      resumeCantonPrivyOrganizationSigners({ ...env.signers(), ticket }),
    ).resolves.toMatchObject({
      status: "executed",
      supersededIntentIds: [fresh.intentId],
    });
  });

  it("never answers executed when Privy moved off to while it superseded", async () => {
    const env = await signersSetup();
    const transaction = await proposeTransaction(env);
    const ticket = await propose(env);
    await approve(env, ticket, ALICE);
    const real = env.privy.adapter.rejectIntent.getMockImplementation()!;
    env.privy.adapter.rejectIntent.mockImplementation(async (input) => {
      // An out-of-band update lands while the old intents are rejected.
      env.privy.setQuorum({
        ...target(env, REPLACE_BOB),
        userIds: [ALICE, MALLORY],
      });
      return real(input);
    });
    await expect(approve(env, ticket, CAROL)).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
    });
    expect(env.privy.intents.get(transaction.intentId)?.status).toBe(
      "rejected",
    );
  });
});

describe("recoverCantonPrivyOrganizationSigners", () => {
  it("refuses a missing wallet, naming the public call that creates it", async () => {
    const env = await signersSetup();
    env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
    await expect(
      recoverCantonPrivyOrganizationSigners({ wallet: env.wallet }),
    ).rejects.toMatchObject({
      code: "MANAGED_WALLET_REQUIRES_RECOVERY",
      message: expect.stringContaining(
        "server.organization(spec).createWallet()",
      ) as unknown,
    });
  });

  it("finds a pending change the app never stored, as a ticket from the declaration", async () => {
    const env = await signersSetup();
    const status = await proposeCantonPrivyOrganizationSigners({
      ...env.signers(),
      to: REPLACE_BOB,
      ttlMs: HOUR,
    });
    // The app crashed before storing the ticket.
    const recovered = await recoverCantonPrivyOrganizationSigners({
      wallet: env.wallet,
    });
    expect(recovered).toEqual([status.ticket]);
    expect(privyWrites(env)).toBe(1);
  });

  it("finds the executed change that explains Privy's signers, which a resume then adopts", async () => {
    const env = await signersSetup();
    // An earlier change, rejected, and the one the members approved at Privy without the app.
    const rejected = await propose(env, {
      threshold: 3,
      userIds: [ALICE, BOB, CAROL],
      authorizationPublicKeysDer: [],
    });
    await rejectCantonPrivyOrganizationSigners({
      ...env.signers(),
      ticket: rejected,
    });
    const status = await proposeCantonPrivyOrganizationSigners({
      ...env.signers(),
      to: REPLACE_BOB,
      ttlMs: HOUR,
    });
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent({
        intentId: status.ticket.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    // Every organization call now fails closed: Privy holds signers the app does not declare.
    await expect(
      proposeTransaction(env, env.wallet, "org-cmd-9"),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
    const [ticket, ...rest] = await recoverCantonPrivyOrganizationSigners({
      wallet: env.wallet,
    });
    expect(rest).toEqual([]);
    expect(ticket).toEqual(status.ticket);
    await expect(
      resumeCantonPrivyOrganizationSigners({
        ...env.signers(),
        ticket: ticket!,
      }),
    ).resolves.toMatchObject({
      status: "executed",
      keyQuorum: target(env, REPLACE_BOB),
    });
  });

  it("picks the executed change that explains Privy's signers now, not an older one", async () => {
    const env = await signersSetup();
    // A to B (Bob replaced by Dave), then B to C (Dave removed), both executed at Privy; the app still declares A.
    const first = await proposeCantonPrivyOrganizationSigners({
      ...env.signers(),
      to: REPLACE_BOB,
      ttlMs: HOUR,
    });
    await authorizeAtPrivy(env, first.ticket.intentId, [ALICE, BOB]);
    const c = {
      keyQuorumId: env.quorum.keyQuorumId,
      threshold: 2,
      userIds: [ALICE, CAROL],
      authorizationPublicKeysDer: [],
    };
    const second = await env.privy.adapter.createKeyQuorumUpdateIntent({
      ...c,
      expiresAtMs: NOW + HOUR,
    });
    await authorizeAtPrivy(env, second.intentId, [ALICE, CAROL]);
    expect(env.privy.quorum()).toEqual(c);
    await expect(
      recoverCantonPrivyOrganizationSigners({ wallet: env.wallet }),
    ).resolves.toEqual([
      {
        version: 1,
        kind: "signers",
        walletId: "org-wallet",
        intentId: second.intentId,
        from: env.quorum,
        to: c,
      },
    ]);
    // Neither explains signers Privy holds now: refused, never the older ticket.
    env.privy.setQuorum({ ...c, userIds: [ALICE, MALLORY] });
    await expect(
      recoverCantonPrivyOrganizationSigners({ wallet: env.wallet }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
  });

  it("refuses signers no executed change explains, and a wallet owned by another quorum", async () => {
    const env = await signersSetup();
    env.privy.setQuorum({ ...env.quorum, userIds: [ALICE, MALLORY] });
    await expect(
      recoverCantonPrivyOrganizationSigners({ wallet: env.wallet }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
    env.privy.setQuorum({ ...env.quorum, keyQuorumId: "kq-other" });
    await expect(
      recoverCantonPrivyOrganizationSigners({ wallet: env.wallet }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
    expect(privyWrites(env)).toBe(0);
  });
});

describe("secrets", () => {
  it("never puts a member's token in an error", async () => {
    const env = await signersSetup();
    const ticket = await propose(env);
    const errors: unknown[] = [];
    env.privy.adapter.authorizeIntent.mockRejectedValueOnce(
      new Error(`401 bad token ${JWTS[ALICE] as string}`),
    );
    for (const run of [
      () => approve(env, ticket, ALICE),
      () => approve(env, ticket, MALLORY),
      () =>
        approveCantonPrivyOrganizationSigners({
          ...env.signers(),
          ticket,
          approval: { userId: MALLORY, jwt: JWTS[MALLORY] as string },
        }),
    ]) {
      errors.push(await run().catch((error: unknown) => error));
    }
    for (const error of errors) {
      expect(error).toBeInstanceOf(CantonPrivyError);
      const shown = JSON.stringify({
        message: (error as Error).message,
        safeContext: (error as CantonPrivyError).safeContext,
      });
      for (const jwt of Object.values(JWTS)) expect(shown).not.toContain(jwt);
    }
  });
});

describe("Privy user IDs with and without did:privy:", () => {
  // Privy's key quorum names a user `did:privy:<id>`; an intent's authorization_details names the same user without
  // the prefix (seen live on DevNet, 30 November 2026).
  const prefixed = {
    keyQuorumId: "kq-acme",
    threshold: 2,
    userIds: ["did:privy:alice", "did:privy:bob"],
    authorizationPublicKeysDer: [],
  } as const;
  const bare = { ...prefixed, userIds: ["bob", "alice"] } as const;

  it("compares quorums as one, but never two different users", () => {
    expect(sameQuorum(prefixed, bare)).toBe(true);
    const other = { ...prefixed, userIds: ["did:privy:alice", "carol"] };
    expect(sameQuorum(prefixed, other)).toBe(false);
    // Only the exact prefix is removed.
    expect(
      sameQuorum(prefixed, {
        ...prefixed,
        userIds: ["DID:PRIVY:alice", "did:privy:bob"],
      }),
    ).toBe(false);
  });

  it("keeps the binding digest over the declared IDs, as operations prepared before the fix recorded it", async () => {
    // SHA-256 hex of JSON ["kq-acme", 2, ["did:privy:alice", "did:privy:bob"], []]: the digest an operation prepared
    // before the did:privy: fix carries in its state. A different value would close every such operation as superseded.
    await expect(keyQuorumDigest(prefixed)).resolves.toBe(
      "41d298b3b954f20be64a82405db7351430f60315e38970c8286f07d411baebeb",
    );
    await expect(
      keyQuorumDigest({
        ...prefixed,
        userIds: ["did:privy:bob", "did:privy:alice"],
      }),
    ).resolves.toBe(await keyQuorumDigest(prefixed));
    // Both digests come from the app's declaration, so a declaration that switches forms reads as changed signers.
    await expect(keyQuorumDigest(bare)).resolves.not.toBe(
      await keyQuorumDigest(prefixed),
    );
  });

  it("refuses a declared quorum naming one user in both forms", () => {
    expect(() =>
      validateKeyQuorumOwner({
        ...prefixed,
        userIds: ["did:privy:alice", "alice"],
      }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
    expect(validateKeyQuorumOwner(bare).userIds).toEqual(["bob", "alice"]);
  });
});
