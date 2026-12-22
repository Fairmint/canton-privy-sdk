/**
 * An organization's party, approved over time: each member approves the proposed topology through a Privy raw-sign
 * intent, and the approval that meets the threshold allocates the party.
 */
import { describe, expect, it } from "vitest";

import {
  PROTOCOL_VERSION,
  type CantonPartyHosting,
  CantonProviderError,
  deriveCantonPrivyStableId,
} from "../../../../src/index.js";
import { encodeCantonPublicKey } from "@fairmint/canton-protocol/party";
import {
  CantonPrivyPartyRefusedError,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyOrganizationPartyTicket,
  type CantonPrivyReplayStore,
} from "../../../../src/server.js";
import {
  approveCantonPrivyOrganizationParty,
  proposeCantonPrivyOrganizationParty,
  rejectCantonPrivyOrganizationParty,
  resumeCantonPrivyOrganizationParty,
} from "../../../../src/server/organization/party.js";
import { isTerminalError } from "../../../../src/server/organization/status.js";
import { createCantonPrivyOrganizationWallet } from "../../../../src/server/organization/wallet.js";

import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  backendFor,
  decide,
  NETWORK_ID,
} from "../../../support/index.js";
import {
  ALICE,
  BOB,
  CAROL,
  HOUR,
  JWTS,
  MALLORY,
  NOW,
  setup,
  type Auth,
  type OrganizationEnv,
  proposeOrganizationTransaction,
} from "../../../support/privy-organization.js";
import {
  TEST_PARTICIPANT_UID,
  generatedTopology,
} from "../../../support/topology.js";
import { RPC_PROTOCOL } from "../../../../src/core/wire.js";
import { bytesToBase64 } from "../../../../src/core/encoding.js";
import { ORGANIZATION_PARTY_MAX_TTL_MS } from "../../../../src/server/backend/options.js";

const DAY = 24 * HOUR;
/** A declaration of the signers for a backend that is only constructed. */
const DECLARED = {
  keyQuorumId: "kq-acme",
  threshold: 1,
  userIds: [ALICE],
  authorizationPublicKeysDer: [],
} as const;

const HOSTING: CantonPartyHosting = {
  participants: [
    { participantUid: TEST_PARTICIPANT_UID, permission: "CONFIRMATION" },
    {
      participantUid: `second::1220${"cd".repeat(32)}`,
      permission: "CONFIRMATION",
    },
  ],
  confirmationThreshold: 2,
};

/** Proposes the party `acme` (the env's `partyId`), and returns its ticket as the app would store and read it back. */
async function proposeParty(
  env: OrganizationEnv,
  ttlMs = 3 * DAY,
  requestId?: string,
): Promise<CantonPrivyOrganizationPartyTicket> {
  const status = await proposeCantonPrivyOrganizationParty({
    ...env.partyBase(ALICE),
    partyHint: "acme",
    ttlMs,
    ...(requestId !== undefined ? { requestId } : {}),
  });
  expect(status).toMatchObject({ status: "pending", partyId: env.partyId });
  if (status.status !== "pending") throw new Error("not pending");
  return JSON.parse(
    JSON.stringify(status.ticket),
  ) as CantonPrivyOrganizationPartyTicket;
}

function approve(
  env: OrganizationEnv,
  ticket: CantonPrivyOrganizationPartyTicket,
  userId: string,
  options: {
    readonly backend?: OrganizationEnv["backend"];
    readonly signal?: AbortSignal;
  } = {},
) {
  return approveCantonPrivyOrganizationParty({
    ...env.partyBase(userId, options.backend),
    ticket,
    approval: { userId, jwt: JWTS[userId] as string },
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/** A replay store that cannot tell a claim without claiming (no `isClaimed`). */
function claimOnlyStore(): CantonPrivyReplayStore {
  const store = createInMemoryCantonPrivyReplayStore();
  return { claim: (input) => store.claim(input) };
}

describe("organization party: approval over time", () => {
  it("allocates once two of three members approved days apart, on two backend instances", async () => {
    const shared = createInMemoryCantonPrivyReplayStore();
    const env = await setup({ appKeyMember: false, replayStore: shared });
    const ticket = await proposeParty(env);
    expect(ticket).toMatchObject({
      version: 1,
      kind: "party",
      walletId: "org-wallet",
      prepared: {
        purpose: "external-party-topology",
        partyId: env.partyId,
        expiresAt: new Date(NOW + 3 * DAY).toISOString(),
      },
    });
    // The wallet's policy judged the exact topology; Privy's intent is over its multi-hash and expires with it.
    expect(env.policy.authorize).toHaveBeenCalledTimes(1);
    expect(env.policy.authorize).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "party",
        partyId: env.partyId,
        partyHint: "acme",
      }),
      expect.anything(),
    );
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenCalledWith(
      expect.objectContaining({
        walletId: "org-wallet",
        payloadHex: ticket.prepared.payloadHex,
        expiresAtMs: NOW + 3 * DAY,
      }),
    );
    expect(env.authorizeParty).toHaveBeenCalledTimes(1);
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();

    // Another instance (same secret, the same shared replay store), a day later: nothing in memory from the proposal.
    const other = await env.makeBackend(shared);
    env.advance(DAY);
    await expect(
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job", other),
        ticket,
      }),
    ).resolves.toMatchObject({
      status: "pending",
      partyId: env.partyId,
      intentStatus: "pending",
      approvals: [{ threshold: 2, approved: 0 }],
    });
    await expect(approve(env, ticket, BOB)).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    // Carol signs in a day later still, on the other instance: her approval meets the threshold and allocates.
    env.advance(DAY);
    const allocated = await approve(env, ticket, CAROL, { backend: other });
    expect(allocated).toMatchObject({
      status: "allocated",
      partyId: env.partyId,
      publicKeyDer: encodeCantonPublicKey(env.key.publicKeyDer),
      outcome: "created",
      receipt: {
        operationId: ticket.prepared.operationId,
        requestId: ticket.prepared.requestId,
        partyId: env.partyId,
        outcome: "created",
      },
    });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
    expect(env.partyLedger.allocate.mock.calls[0]?.[0]).toMatchObject({
      partyId: env.partyId,
      partyHint: "acme",
      multiHashHex: ticket.prepared.payloadHex,
      synchronizerId: SYNCHRONIZER,
    });
    expect(
      env.authorizeActor.mock.calls.map(([call]) => [
        call.action,
        call.kind,
        call.caller.userId,
      ]),
    ).toEqual([
      ["propose", "party", ALICE],
      ["approve", "party", BOB],
      ["approve", "party", CAROL],
      ["execute", "party", CAROL],
    ]);
  });

  it("never creates the organization wallet: a missing one is MANAGED_WALLET_REQUIRES_RECOVERY before the backend is asked", async () => {
    const env = await setup({ appKeyMember: false });
    env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
    await expect(
      proposeCantonPrivyOrganizationParty({
        ...env.partyBase(ALICE),
        partyHint: "acme",
        ttlMs: DAY,
      }),
    ).rejects.toMatchObject({ code: "MANAGED_WALLET_REQUIRES_RECOVERY" });
    expect(env.privy.adapter.createKeyQuorumWallet).not.toHaveBeenCalled();
    expect(env.privy.adapter.createWallet).not.toHaveBeenCalled();
    expect(env.partyLedger.findParty).not.toHaveBeenCalled();
    expect(env.authorizeActor).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  });

  it("recovers a party the participant already has: nothing is proposed, signed or allocated", async () => {
    const env = await setup({ appKeyMember: false });
    env.partyLedger.parties.add(env.partyId);
    await expect(
      proposeCantonPrivyOrganizationParty({
        ...env.partyBase(ALICE),
        partyHint: "acme",
        ttlMs: DAY,
      }),
    ).resolves.toEqual({
      status: "allocated",
      partyId: env.partyId,
      publicKeyDer: expect.any(String),
      outcome: "recovered",
    });
    expect(env.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(env.policy.authorize).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  });

  it("never allocates twice: a repeated resume reports the party recovered, with or without isClaimed", async () => {
    for (const store of [
      createInMemoryCantonPrivyReplayStore(),
      claimOnlyStore(),
    ]) {
      const env = await setup({ appKeyMember: false, replayStore: store });
      const ticket = await proposeParty(env);
      await approve(env, ticket, ALICE);
      await expect(approve(env, ticket, BOB)).resolves.toMatchObject({
        status: "allocated",
        outcome: "created",
      });
      const other = await env.makeBackend(store);
      for (const call of [
        () =>
          resumeCantonPrivyOrganizationParty({
            ...env.partyBase("job", other),
            ticket,
          }),
        () => approve(env, ticket, CAROL, { backend: other }),
      ]) {
        await expect(call()).resolves.toEqual({
          status: "allocated",
          partyId: env.partyId,
          publicKeyDer: expect.any(String),
          outcome: "recovered",
          ticket,
        });
      }
      expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
      // Carol's approval was never recorded: the proposal was already allocated.
      expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(2);
    }
  });

  it("answers a repeated resume -32002 when the backend's lookup fails or does not find the party, still with no second allocation", async () => {
    for (const lookup of ["fails", "not-found"] as const) {
      const env = await setup({ appKeyMember: false });
      const ticket = await proposeParty(env);
      await approve(env, ticket, ALICE);
      await approve(env, ticket, BOB);
      expect(env.partyLedger.allocate, lookup).toHaveBeenCalledTimes(1);
      if (lookup === "fails") {
        env.partyLedger.findParty.mockRejectedValue(new Error("unavailable"));
      } else {
        env.partyLedger.findParty.mockResolvedValue({ exists: false });
      }
      await expect(
        resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket }),
        lookup,
      ).rejects.toMatchObject({ code: -32002 });
      expect(env.partyLedger.allocate, lookup).toHaveBeenCalledTimes(1);
    }
  });
});

describe("organization party: unsigned ends", () => {
  it("closes a rejected proposal so it can never be allocated, and lets the organization propose the same party again", async () => {
    // Canton's multi-hash is the same for every proposal of one party: closing one must not stop the next.
    const env = await setup({ appKeyMember: false });
    const first = await proposeParty(env);
    await approve(env, first, ALICE);
    await rejectCantonPrivyOrganizationParty({
      ...env.partyBase(BOB),
      ticket: first,
    });
    expect(env.privy.intents.get(first.intentId)?.status).toBe("rejected");
    // Closed: a later approval or resume is outcome unknown (the store cannot tell a close from an allocation) and
    // the participant has no such party, so it stays -32002.
    await expect(approve(env, first, CAROL)).rejects.toMatchObject({
      code: -32002,
    });
    await expect(
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job"),
        ticket: first,
      }),
    ).rejects.toMatchObject({ code: -32002 });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();

    // Rejected in Privy's dashboard instead: the first resume that sees it closes the proposal and reports it.
    const second = await proposeParty(env);
    expect(second.prepared.operationId).toBe(first.prepared.operationId);
    await env.privy.adapter.rejectIntent({ intentId: second.intentId });
    await expect(
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job"),
        ticket: second,
      }),
    ).rejects.toMatchObject({ code: "USER_REJECTED" });

    const third = await proposeParty(env);
    expect(third.prepared.payloadHex).toBe(first.prepared.payloadHex);
    await approve(env, third, ALICE);
    await expect(approve(env, third, CAROL)).resolves.toMatchObject({
      status: "allocated",
      outcome: "created",
    });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
    expect(
      env.authorizeActor.mock.calls
        .filter(([call]) => call.action === "reject")
        .map(([call]) => [call.kind, call.caller.userId]),
    ).toEqual([["party", BOB]]);
  });

  it("reports an expired proposal as not allocated, by Privy's expiry and by the backend's own clock", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env, HOUR);
    await approve(env, ticket, ALICE);
    env.advance(2 * HOUR);
    // Privy expired the intent.
    await expect(
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket }),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    await expect(approve(env, ticket, BOB)).rejects.toMatchObject({
      code: -32002,
    });

    // Privy still reports the intent pending (its clock, or a stale read), but the proposal expired by the backend's.
    const late = await proposeParty(env, HOUR);
    const stored = env.privy.intents.get(late.intentId);
    if (stored) stored.expiresAtMs += DAY;
    env.advance(2 * HOUR);
    await expect(
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job"),
        ticket: late,
      }),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("bounds the lifetime: 72 hours at most (Privy's intent expiry cap), and the backend's maxPartyTtlMs", async () => {
    const env = await setup({ appKeyMember: false, maxPartyTtlMs: 2 * DAY });
    for (const ttlMs of [
      59_000,
      ORGANIZATION_PARTY_MAX_TTL_MS + 1,
      1.5 * HOUR + 0.5,
    ]) {
      await expect(
        proposeCantonPrivyOrganizationParty({
          ...env.partyBase(ALICE),
          partyHint: "acme",
          ttlMs,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    await expect(
      proposeCantonPrivyOrganizationParty({
        ...env.partyBase(ALICE),
        partyHint: "acme",
        ttlMs: 60 * HOUR,
      }),
    ).rejects.toMatchObject({ code: -32602 });
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
    await expect(proposeParty(env, 2 * DAY)).resolves.toBeDefined();

    for (const maxPartyTtlMs of [
      14 * 60_000,
      ORGANIZATION_PARTY_MAX_TTL_MS + 1,
    ]) {
      await expect(
        backendFor({
          networkId: NETWORK_ID,
          audience: AUDIENCE,
          secret: SECRET,
          replayStore: createInMemoryCantonPrivyReplayStore(),
          ledger: createTestLedger(),
          synchronizerId: SYNCHRONIZER,
          organization: {
            keyQuorum: () => DECLARED,
            maxPartyTtlMs,
          },
          policy: {
            writes: () => true,
            account: async (_auth, claimed) => claimed,
            organization: {
              actor: () => true,
            },
          },
        }),
      ).rejects.toThrow(/maxPartyTtlMs/u);
    }
  });
});

describe("organization party: refusals", () => {
  it("refuses a relay under the name of a member who already approved, before Privy counts it", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    await expect(approve(env, ticket, BOB)).resolves.toMatchObject({
      status: "pending",
    });
    env.privy.adapter.authorizeIntent.mockClear();
    // Bob approved already: his own token again is refused (a member approves once).
    await expect(
      approveCantonPrivyOrganizationParty({
        ...env.partyBase(BOB),
        ticket,
        approval: { userId: BOB, jwt: JWTS[BOB] as string },
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    // Carol's token under Bob's name is refused before that: the token is not Bob's.
    await expect(
      approveCantonPrivyOrganizationParty({
        ...env.partyBase(BOB),
        ticket,
        approval: { userId: BOB, jwt: JWTS[CAROL] as string },
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses a caller who is not a member to propose, approve or allocate", async () => {
    const env = await setup({
      appKeyMember: false,
      authorizeActor: ({ caller: auth, action }) =>
        [ALICE, BOB, CAROL].includes(auth.userId) ||
        (auth.userId === "job" && action !== "execute"),
    });
    await expect(
      proposeCantonPrivyOrganizationParty({
        ...env.partyBase(MALLORY),
        partyHint: "acme",
        ttlMs: DAY,
      }),
    ).rejects.toMatchObject({ code: 4100, data: { submitted: false } });
    expect(env.authorizeParty).not.toHaveBeenCalled();
    expect(env.partyLedger.generateTopology).not.toHaveBeenCalled();

    const ticket = await proposeParty(env);
    // Mallory as the caller, even with a member's token.
    await expect(
      approveCantonPrivyOrganizationParty({
        ...env.partyBase(MALLORY),
        ticket,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).rejects.toMatchObject({ code: 4100 });
    // Mallory's own token is not a quorum member's, refused before anything is asked.
    await expect(approve(env, ticket, MALLORY)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    await expect(
      rejectCantonPrivyOrganizationParty({
        ...env.partyBase(MALLORY),
        ticket,
      }),
    ).rejects.toMatchObject({ code: 4100 });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();

    // Both members approve through Privy's dashboard; the job that resumes may not allocate: refused, and left
    // unclaimed for an allowed caller.
    await env.privy.adapter.authorizeIntent({
      intentId: ticket.intentId,
      userJwt: JWTS[ALICE] as string,
    });
    await env.privy.adapter.authorizeIntent({
      intentId: ticket.intentId,
      userJwt: JWTS[BOB] as string,
    });
    await expect(
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket }),
    ).rejects.toMatchObject({ code: 4100, data: { submitted: false } });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
    await expect(
      resumeCantonPrivyOrganizationParty({ ...env.partyBase(CAROL), ticket }),
    ).resolves.toMatchObject({ status: "allocated", outcome: "created" });
  });

  it("refuses a signature Privy returns that is not the wallet's key over the multi-hash", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    env.privy.setSigningKey(await createEd25519Key("mallory"));
    await approve(env, ticket, ALICE);
    await expect(approve(env, ticket, BOB)).rejects.toMatchObject({
      code: "PRIVY_SIGNATURE_INVALID",
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses a tampered ticket: another intent, a swapped payload, a forged token, another party or a transaction's ticket", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    // A second proposal of the same party with its own intent, over another genuine topology (Canton's v30 message, so
    // another multi-hash; the same version would give the same one).
    env.partyLedger.generateTopology.mockImplementationOnce(async (input) => {
      const partyId = `${input.partyHint}::${input.publicKeyFingerprint}`;
      return {
        partyId,
        ...(await generatedTopology({
          partyId,
          publicKeyDer: input.publicKeyDer,
          protoVersion: 30,
        })),
      };
    });
    const other = await proposeParty(env);
    expect(other.prepared.payloadHex).not.toBe(ticket.prepared.payloadHex);
    const call = (tampered: unknown) =>
      approve(env, tampered as CantonPrivyOrganizationPartyTicket, ALICE);

    // Another proposal's intent: not over the authenticated hash.
    await expect(
      call({ ...ticket, intentId: other.intentId }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    // The other proposal's payload and intent under this binding token: not the operation the token authenticates.
    await expect(
      call({
        ...ticket,
        intentId: other.intentId,
        prepared: {
          ...ticket.prepared,
          payloadHex: other.prepared.payloadHex,
          payloadBase64: other.prepared.payloadBase64,
        },
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    // Its expiry rewritten: decides nothing, refused the same way.
    await expect(
      call({
        ...ticket,
        prepared: {
          ...ticket.prepared,
          expiresAt: new Date(NOW + 2 * DAY).toISOString(),
        },
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    // A forged binding token.
    await expect(
      call({
        ...ticket,
        prepared: {
          ...ticket.prepared,
          bindingToken: `${ticket.prepared.bindingToken.slice(0, -4)}AAAA`,
        },
      }),
    ).rejects.toMatchObject({ code: 4100 });
    // Another party (another key's namespace), and a transaction's ticket.
    await expect(
      call({
        ...ticket,
        prepared: {
          ...ticket.prepared,
          partyId: (await createEd25519Key("acme")).partyId,
        },
      }),
    ).rejects.toMatchObject({ code: "WALLET_PUBLIC_KEY_MISMATCH" });
    const transaction = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      commands: [
        {
          ExerciseCommand: {
            templateId:
              "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
            contractId:
              "00d100000000000000000000000000000000000000000000000000000000000000",
            choice: "MintOffer_Accept",
            choiceArgument: {
              extraArgs: { context: { values: {} }, meta: { values: {} } },
            },
          },
        },
      ],
    });
    await expect(
      call({ ...transaction.ticket, kind: "party" }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("keeps the actor hook and the claim: a proposal never allocates through the plain path, nor a plain topology through the organization path", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env, 10 * 60_000);
    const signatureBase64 = bytesToBase64(
      Uint8Array.from(
        Buffer.from(await env.key.signHex(ticket.prepared.payloadHex), "hex"),
      ),
    );
    const allocate = (
      prepared: typeof ticket.prepared,
      organization: boolean,
    ) =>
      env.backend.handle(
        {
          protocol: RPC_PROTOCOL,
          version: PROTOCOL_VERSION,
          op: "allocateParty",
          account: {
            partyId: env.partyId,
            publicKeyDer: env.key.publicKeyDer,
          },
          params: {
            operationId: prepared.operationId,
            requestId: prepared.requestId,
            bindingToken: prepared.bindingToken,
            publicKeyDer: env.key.publicKeyDer,
            signatureBase64,
            ...(organization ? { organization: true } : {}),
          },
        },
        { userId: ALICE },
      );
    // The proposal, signed, sent without `organization`: refused before the ledger.
    await expect(allocate(ticket.prepared, false)).resolves.toMatchObject({
      body: { error: { code: -32602, data: { submitted: false } } },
    });

    // A plain topology (prepareParty without organization), sent as an organization's: refused.
    const plain = await env.backend.handle(
      {
        protocol: RPC_PROTOCOL,
        version: PROTOCOL_VERSION,
        op: "prepareParty",
        account: {
          partyId: env.partyId,
          publicKeyDer: env.key.publicKeyDer,
        },
        params: { requestId: "plain-1", partyHint: "acme" },
      },
      { userId: ALICE },
    );
    const plainPrepared = (plain.body as { result: typeof ticket.prepared })
      .result;
    await expect(allocate(plainPrepared, true)).resolves.toMatchObject({
      body: { error: { code: -32602 } },
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("is refused by a backend without organization or onboarding", async () => {
    const env = await setup({ appKeyMember: false });
    const withoutOrganization = await backendFor({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      ledger: createTestLedger(),
      synchronizerId: SYNCHRONIZER,
      parties: createTestPartyLedger(),
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        party: {
          allow: () => true,
        },
      },
    });
    await expect(
      proposeCantonPrivyOrganizationParty({
        ...env.partyBase(ALICE, withoutOrganization),
        partyHint: "acme",
        ttlMs: DAY,
      }),
    ).rejects.toMatchObject({ code: -32602 });

    const ticket = await proposeParty(env);
    const withoutOnboarding = await backendFor({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ledger: createTestLedger(),
      synchronizerId: SYNCHRONIZER,
      organization: {
        keyQuorum: env.keyQuorum,
      },
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        organization: {
          actor: () => true,
        },
      },
    });
    await expect(
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job", withoutOnboarding),
        ticket,
      }),
    ).rejects.toMatchObject({ code: -32601 });
  });
});

describe("organization party: the app's allocation hook", () => {
  it("leaves the proposal allocatable when the hook refuses the party before allocate()", async () => {
    let refuse = true;
    const env = await setup({
      appKeyMember: false,
      onboardingAllocate: async ({ allocate }) => {
        if (refuse) {
          throw new CantonPrivyPartyRefusedError("not yet", {
            reason: "org-not-ready",
          });
        }
        await allocate();
      },
    });
    const ticket = await proposeParty(env);
    await approve(env, ticket, ALICE);
    await expect(approve(env, ticket, BOB)).rejects.toMatchObject({
      code: -32000,
      data: { submitted: false, reason: "org-not-ready" },
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
    // Nothing reached the ledger, so the approved proposal is still allocatable: the quorum's approval is not lost.
    refuse = false;
    await expect(
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket }),
    ).resolves.toMatchObject({ status: "allocated", outcome: "created" });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
    // And still only once.
    await expect(
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket }),
    ).resolves.toMatchObject({ status: "allocated", outcome: "recovered" });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it("answers outcome unknown when the hook refuses a proposal another call has submitted", async () => {
    let row = false;
    const env = await setup({
      appKeyMember: false,
      partyHosting: HOSTING,
      onboardingAllocate: async ({ allocate }) => {
        if (row) throw new CantonPrivyPartyRefusedError("the row is taken");
        row = true;
        await allocate();
      },
    });
    const ticket = await proposeParty(env);
    await approve(env, ticket, ALICE);
    // Both read the proposal as unclaimed; the first submits it while the second is at the hook.
    const resume = () =>
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket });
    const answers = await Promise.allSettled([
      approve(env, ticket, BOB),
      approve(env, ticket, CAROL),
      resume(),
      resume(),
    ]);
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
    for (const answer of answers) {
      if (answer.status === "fulfilled") {
        expect(answer.value.status).toBe("pending");
        continue;
      }
      expect(answer.reason).toMatchObject({ code: -32002 });
    }
  });

  it("leaves the proposal allocatable when the hook returns without calling allocate()", async () => {
    let skip = true;
    const env = await setup({
      appKeyMember: false,
      onboardingAllocate: async ({ allocate }) => {
        if (!skip) await allocate();
      },
    });
    const ticket = await proposeParty(env);
    await approve(env, ticket, ALICE);
    await expect(approve(env, ticket, BOB)).rejects.toMatchObject({
      code: -32603,
      data: { submitted: false },
    });
    skip = false;
    await expect(
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket }),
    ).resolves.toMatchObject({ status: "allocated", outcome: "created" });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it("claims inside allocate(): a proposal already allocated never reaches the ledger again through the hook", async () => {
    const env = await setup({
      appKeyMember: false,
      replayStore: claimOnlyStore(),
      onboardingAllocate: async ({ allocate }) => {
        await allocate();
      },
    });
    const ticket = await proposeParty(env);
    await approve(env, ticket, ALICE);
    await expect(approve(env, ticket, BOB)).resolves.toMatchObject({
      status: "allocated",
      outcome: "created",
    });
    // The intent is executed, the store cannot tell a claim without claiming, and the backend's lookup does not find
    // the party: the second allocate() is refused by the claim, before the ledger, as outcome unknown.
    env.partyLedger.findParty.mockResolvedValue({ exists: false });
    await expect(
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket }),
    ).rejects.toMatchObject({ code: -32002 });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
  });
});

describe("organization party: cancellation", () => {
  it("keeps an abort found before the allocation is dispatched as not allocated", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    await approve(env, ticket, ALICE);
    const controller = new AbortController();
    controller.abort();
    await expect(
      approve(env, ticket, BOB, { signal: controller.signal }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
    // Nothing was spent: a later approval allocates.
    await expect(approve(env, ticket, BOB)).resolves.toMatchObject({
      status: "allocated",
      outcome: "created",
    });
  });

  it("reports a cancellation while the ledger allocates as outcome unknown (-32002), and does not look further", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    await approve(env, ticket, ALICE);
    const controller = new AbortController();
    env.partyLedger.allocate.mockImplementationOnce(() => {
      queueMicrotask(() => controller.abort());
      return new Promise(() => undefined);
    });
    const error = (await approve(env, ticket, BOB, {
      signal: controller.signal,
    }).catch((caught: unknown) => caught)) as CantonProviderError;
    expect(error).toBeInstanceOf(CantonProviderError);
    expect(error.code).toBe(-32002);
    expect(error.data?.["submitted"]).not.toBe(false);
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
    expect(env.partyLedger.findPartyMock).toHaveBeenCalledTimes(1); // the proposal's own lookup only
  });

  it("sees an abort raised inside the intent adapter's call instead of hanging", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    const controller = new AbortController();
    env.privy.adapter.getIntent.mockImplementationOnce(() => {
      controller.abort();
      return new Promise<never>(() => undefined);
    });
    const outcome = await Promise.race([
      resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job"),
        ticket,
        signal: controller.signal,
      }).catch((caught: unknown) => caught),
      new Promise((resolve) => setTimeout(() => resolve("hung"), 500)),
    ]);
    expect(outcome).toMatchObject({ code: "SIGNING_ABORTED" });
  });
});

describe("organization party under the backend's topology checks", () => {
  it("requires a valid partyHint to propose, before Privy is asked", async () => {
    const env = await setup({ appKeyMember: false });
    for (const partyHint of [
      undefined,
      "",
      "  ",
      "a::b",
      "trésor",
      "acme:",
      "x".repeat(186),
    ]) {
      await expect(
        proposeCantonPrivyOrganizationParty({
          ...env.partyBase(ALICE),
          ttlMs: DAY,
          ...(partyHint !== undefined ? { partyHint } : {}),
        } as Parameters<typeof proposeCantonPrivyOrganizationParty<Auth>>[0]),
        String(partyHint),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(env.privy.adapter.createKeyQuorumWallet).not.toHaveBeenCalled();
    expect(env.partyLedger.findParty).not.toHaveBeenCalled();
  });

  it("looks the organization wallet up by its one derived external ID and creates it without an SDK chainType", async () => {
    const env = await setup({ appKeyMember: false });
    env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
    await createCantonPrivyOrganizationWallet({ wallet: env.wallet });
    await proposeCantonPrivyOrganizationParty({
      ...env.partyBase(ALICE),
      partyHint: "acme",
      ttlMs: DAY,
    });
    expect(env.privy.adapter.findWalletByExternalId).toHaveBeenCalledTimes(2);
    const externalId = deriveCantonPrivyStableId("canton_privy", [
      "devnet/org/acme",
    ]);
    expect(env.privy.adapter.findWalletByExternalId).toHaveBeenCalledWith(
      expect.objectContaining({ externalId }),
    );
    const created = env.privy.adapter.createKeyQuorumWallet.mock.calls[0]?.[0];
    expect(created).toMatchObject({ externalId, ownerKeyQuorumId: "kq-acme" });
    expect(created).not.toHaveProperty("chainType");
  });

  it("proposes only the recomputed topology multi-hash: a participant's wrong hash or a foreign participant is refused before the policy and the intent", async () => {
    for (const tamper of ["multiHash", "participant"] as const) {
      const env = await setup({ appKeyMember: false });
      const original =
        env.partyLedger.generateTopology.getMockImplementation()!;
      if (tamper === "multiHash") {
        env.partyLedger.generateTopology.mockImplementationOnce(
          async (input) => ({
            ...(await original(input)),
            multiHashHex: "22".repeat(34),
          }),
        );
      } else {
        env.partyLedger.participantId.mockResolvedValue(
          `participant2::1220${"cd".repeat(32)}`,
        );
      }
      await expect(
        proposeCantonPrivyOrganizationParty({
          ...env.partyBase(ALICE),
          partyHint: "acme",
          ttlMs: DAY,
        }),
        tamper,
      ).rejects.toMatchObject({ code: -32603, data: { submitted: false } });
      expect(env.policy.authorize, tamper).not.toHaveBeenCalled();
      expect(
        env.privy.adapter.createRawSignIntent,
        tamper,
      ).not.toHaveBeenCalled();
      expect(env.partyLedger.allocate, tamper).not.toHaveBeenCalled();
    }
  });

  it("creates the intent over exactly the multi-hash recomputed from Canton's topology", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    const generated =
      await env.partyLedger.generateTopology.mock.results[0]?.value;
    expect(ticket.prepared.payloadHex).toBe(generated.multiHashHex);
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenCalledWith(
      expect.objectContaining({ payloadHex: generated.multiHashHex }),
    );
  });

  it("throws a failed party lookup at the proposal, never proposing without it", async () => {
    const env = await setup({ appKeyMember: false });
    env.partyLedger.findParty.mockRejectedValue(new Error("unavailable"));
    await expect(
      proposeCantonPrivyOrganizationParty({
        ...env.partyBase(ALICE),
        partyHint: "acme",
        ttlMs: DAY,
      }),
    ).rejects.toBeInstanceOf(CantonProviderError);
    expect(env.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(env.policy.authorize).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  });

  it("answers partyPending while the other hosts have not accepted, then recovers the party", async () => {
    const env = await setup({ appKeyMember: false, partyHosting: HOSTING });
    const ticket = await proposeParty(env);
    // The wallet's own policy sees the hosts too.
    expect(env.policy.authorize).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "party",
        hosting: { participants: HOSTING.participants, threshold: 2 },
      }),
      expect.anything(),
    );
    await approve(env, ticket, ALICE);
    await expect(approve(env, ticket, BOB)).rejects.toMatchObject({
      code: -32002,
      message: expect.stringContaining("waiting for its other hosts") as string,
      data: { partyPending: true },
    });
    const resume = () =>
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket });
    await expect(resume()).rejects.toMatchObject({ code: -32002 });
    env.partyLedger.parties.add(env.partyId);
    await expect(resume()).resolves.toMatchObject({
      status: "allocated",
      outcome: "recovered",
    });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it.each<[string, boolean, boolean, number]>([
    ["closed as not submitted, in a shared store", true, false, -32000],
    ["unknown once claimed", true, true, -32002],
    ["unknown when another instance may claim it", false, false, -32002],
  ])(
    "refuses a proposal made under another partyHosting: %s",
    async (_name, shared, claimed, code) => {
      const replayStore = {
        ...createInMemoryCantonPrivyReplayStore(),
        ...(shared ? { shared: true as const } : {}),
      };
      const env = await setup({
        appKeyMember: false,
        partyHosting: HOSTING,
        replayStore,
      });
      const ticket = await proposeParty(env);
      await approve(env, ticket, ALICE);
      if (claimed) await approve(env, ticket, BOB).catch(() => undefined);
      const sent = env.partyLedger.allocate.mock.calls.length;
      const changed = await env.makeBackend(replayStore, {
        ...HOSTING,
        confirmationThreshold: 1,
      });
      const answer = claimed
        ? resumeCantonPrivyOrganizationParty({
            ...env.partyBase("job", changed),
            ticket,
          })
        : approve(env, ticket, BOB, { backend: changed });
      const error = (await answer.catch((caught: unknown) => caught)) as {
        code: number;
        data?: { submitted?: boolean };
      };
      // Closed for good is the proposal's final state: a later run would only read it as claimed.
      expect(isTerminalError(error)).toBe(code === -32000);
      expect(error.code).toBe(code);
      expect(error.data?.submitted).toBe(code === -32000 ? false : undefined);
      expect(env.partyLedger.allocate).toHaveBeenCalledTimes(sent);
      if (code !== -32000) return;
      // An instance still on the earlier setting cannot submit it any more.
      await resumeCantonPrivyOrganizationParty({
        ...env.partyBase("job"),
        ticket,
      }).catch(() => undefined);
      expect(env.partyLedger.allocate).toHaveBeenCalledTimes(sent);
    },
  );

  it("checks the topology again before the claim: a refused allocation leaves the approved proposal allocatable", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    await approve(env, ticket, ALICE);
    // The participant now names another participant: the token's topology no longer hosts the party here.
    env.partyLedger.participantId.mockResolvedValue(
      `participant2::1220${"cd".repeat(32)}`,
    );
    await expect(approve(env, ticket, BOB)).rejects.toMatchObject({
      code: -32603,
      message: "The prepared party operation does not match its topology.",
      data: { submitted: false },
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
    env.partyLedger.participantId.mockReset();
    env.partyLedger.participantId.mockResolvedValue(TEST_PARTICIPANT_UID);
    await expect(
      resumeCantonPrivyOrganizationParty({ ...env.partyBase("job"), ticket }),
    ).resolves.toMatchObject({ status: "allocated", outcome: "created" });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it("asks authorizeActor for close (kind party) before a terminal intent status closes a live proposal", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    const before = env.authorizeActor.mock.calls.length;
    const refused = await env.backend.handle(
      {
        protocol: RPC_PROTOCOL,
        version: PROTOCOL_VERSION,
        op: "organizationAction",
        account: {
          partyId: env.partyId,
          publicKeyDer: env.key.publicKeyDer,
        },
        params: {
          action: "close",
          kind: "party",
          operationId: ticket.prepared.operationId,
          requestId: ticket.prepared.requestId,
          bindingToken: ticket.prepared.bindingToken,
          payloadHex: ticket.prepared.payloadHex,
          intentStatus: "rejected",
        },
      },
      { userId: MALLORY },
    );
    expect(refused.body).toMatchObject({
      error: { code: 4100, data: { submitted: false } },
    });
    expect(
      env.authorizeActor.mock.calls
        .slice(before)
        .map(([call]) => [call.action, call.kind, call.caller.userId]),
    ).toEqual([["close", "party", MALLORY]]);
    // Nothing was claimed: the members' approvals allocate it.
    await approve(env, ticket, ALICE);
    await expect(approve(env, ticket, BOB)).resolves.toMatchObject({
      status: "allocated",
      outcome: "created",
    });
  });

  it("refuses a 3-day proposal sent through the plain allocateParty as an organization's (verified, then refused)", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env, 3 * DAY);
    const response = await env.backend.handle(
      {
        protocol: RPC_PROTOCOL,
        version: PROTOCOL_VERSION,
        op: "allocateParty",
        account: {
          partyId: env.partyId,
          publicKeyDer: env.key.publicKeyDer,
        },
        params: {
          operationId: ticket.prepared.operationId,
          requestId: ticket.prepared.requestId,
          bindingToken: ticket.prepared.bindingToken,
          publicKeyDer: env.key.publicKeyDer,
          signatureBase64: bytesToBase64(
            Uint8Array.from(
              Buffer.from(
                await env.key.signHex(ticket.prepared.payloadHex),
                "hex",
              ),
            ),
          ),
        },
      },
      { userId: ALICE },
    );
    expect(response.body).toMatchObject({
      error: {
        code: -32602,
        message:
          "The prepared party is an organization's proposal: allocate it with organization: true.",
        data: { submitted: false },
      },
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("accepts a backend ttlMs of 24 hours next to a shorter organization.maxPartyTtlMs", async () => {
    await expect(
      backendFor({
        networkId: NETWORK_ID,
        audience: AUDIENCE,
        secret: SECRET,
        replayStore: createInMemoryCantonPrivyReplayStore(),
        ledger: createTestLedger(),
        synchronizerId: SYNCHRONIZER,
        ttlMs: DAY,
        parties: createTestPartyLedger(),
        organization: {
          keyQuorum: () => DECLARED,
          maxPartyTtlMs: 15 * 60_000,
        },
        policy: {
          writes: () => true,
          account: async (_auth, claimed) => claimed,
          party: {
            allow: () => true,
          },
          organization: {
            actor: () => true,
          },
        },
      }),
    ).resolves.toBeDefined();
  });
});
