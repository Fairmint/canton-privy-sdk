/**
 * `server.organization(spec)` beyond one ticket: an intent executed outside the app completes from a verified
 * webhook delivery or from a sweep (`listIntents` + `resumeByIntent`), once, whatever runs concurrently; intents opened
 * under old signers are flagged and closed; and members approve by signature (`approvalRequest`) or with an MFA token.
 * Privy is the in-memory fake of the organization tests (members kept as they were when an intent was opened, as live).
 */
import { PrivyClient } from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import {
  signCantonPrivyOrganizationApproval,
  type CantonPrivyOrganizationIntentRequest,
  type CantonPrivyOrganizationTicketCheck,
} from "../../../../src/browser.js";
import {
  CantonPrivyError,
  type Cip103Command,
  toSafeCantonPrivyError,
} from "../../../../src/index.js";
import { verifyPrivyWebhook } from "../../../../src/privy-node.js";
import { createInMemoryCantonPrivyReplayStore } from "../../../../src/server.js";
import type {
  CantonPrivyOrganization,
  CantonPrivyOrganizationTicket,
  CantonPrivyOrganizationTransactionTicket,
  PrivyKeyQuorumOwner,
} from "../../../../src/server.js";
import { TEST_PARTICIPANT_UID } from "../../../support/index.js";
import { API_URL, APP_ID, APP_SECRET } from "../../../support/privy-api.js";
import {
  ALICE,
  BOB,
  CAROL,
  HOUR,
  JWTS,
  MALLORY,
  appCommand,
  fakeApprovalSignature,
  setup,
  type Auth,
  type OrganizationEnv,
} from "../../../support/privy-organization.js";
import { WEBHOOK_SECRET, signWebhook } from "../../../support/privy-tokens.js";

const DAVE = "did:privy:dave";
/** The Privy app ID the fake adapter puts in every approval request. */
const PAGE_APP_ID = "test-app";

/** The app's ticket store: one row per intent, as the app keeps it (JSON). */
function ticketStore() {
  const rows = new Map<string, string>();
  return {
    save: (ticket: CantonPrivyOrganizationTicket) =>
      rows.set(ticket.intentId, JSON.stringify(ticket)),
    loadTicket: vi.fn(async (intentId: string) => {
      const row = rows.get(intentId);
      return row === undefined
        ? null
        : (JSON.parse(row) as CantonPrivyOrganizationTicket);
    }),
  };
}

function organization(
  env: OrganizationEnv,
  keyQuorum: PrivyKeyQuorumOwner = env.quorum,
  caller = "job",
): CantonPrivyOrganization<Auth> {
  return env.server.organization({
    wallet: { ...env.spec, keyQuorum },
    partyId: env.partyId,
    auth: { userId: caller },
  }) as CantonPrivyOrganization<Auth>;
}

async function proposeRaw(
  org: CantonPrivyOrganization<Auth>,
  contractId = "00a100000000000000000000000000000000000000000000000000000000000000",
): Promise<CantonPrivyOrganizationTransactionTicket> {
  const ticket = await org.propose({
    kind: "transaction",
    submission: { commands: [appCommand(contractId)] },
    ttlMs: HOUR,
  });
  expect(ticket.kind).toBe("transaction");
  return ticket as CantonPrivyOrganizationTransactionTicket;
}

/** Members approve at Privy directly (its dashboard, another app): the SDK is not called. */
async function approveOutside(
  env: OrganizationEnv,
  intentId: string,
  members: readonly string[],
) {
  for (const userId of members) {
    await env.privy.adapter.authorizeIntent({
      intentId,
      userJwt: JWTS[userId] as string,
    });
  }
}

function webhookClient() {
  return new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: () => Promise.reject(new Error("no HTTP in webhook deliveries")),
    maxRetries: 0,
    logLevel: "off",
  });
}

/** A signed `intent.*` delivery, verified as the app's webhook route verifies it. */
function deliver(type: string, intentId: string, status: string) {
  const payload = JSON.stringify({
    type,
    event_id: `evt-${intentId}-${type}`,
    intent_id: intentId,
    intent_type: "RAW_SIGN",
    status,
    created_at: 1_700_000_000_000,
    expires_at: 1_700_086_400_000,
  });
  return verifyPrivyWebhook({
    client: webhookClient(),
    signingSecret: WEBHOOK_SECRET,
    payload,
    headers: signWebhook(payload),
  });
}

/**
 * Every page of the organization's intents, as a cron's sweep walks them: one intent that throws never stops the rest,
 * and answers its error's code.
 */
async function sweep(
  org: CantonPrivyOrganization<Auth>,
  loadTicket: (
    intentId: string,
  ) => Promise<CantonPrivyOrganizationTicket | null>,
) {
  const results = [];
  let cursor: string | undefined;
  do {
    const page = await org.listIntents({
      includeSuperseded: true,
      ...(cursor !== undefined ? { cursor } : {}),
    });
    for (const intent of page.intents) {
      const { intentId } = intent;
      try {
        results.push(await org.resumeByIntent({ intentId, loadTicket }));
      } catch (error) {
        results.push({ intentId, code: toSafeCantonPrivyError(error).code });
      }
    }
    cursor = page.next;
  } while (cursor !== undefined);
  return results;
}

function errorText(error: unknown): string {
  const parts: string[] = [];
  let current: unknown = error;
  while (current instanceof Error) {
    parts.push(
      current.message,
      current.stack ?? "",
      JSON.stringify(current, Object.getOwnPropertyNames(current)),
    );
    current = current.cause;
  }
  return parts.join("\n");
}

describe("an intent executed outside the app", () => {
  it("says that a party it submitted waits for its other hosts, then claimed, then recovered", async () => {
    const env = await setup({
      appKeyMember: false,
      partyHosting: {
        participants: [
          { participantUid: TEST_PARTICIPANT_UID, permission: "CONFIRMATION" },
          {
            participantUid: `second::1220${"cd".repeat(32)}`,
            permission: "CONFIRMATION",
          },
        ],
        confirmationThreshold: 2,
      },
    });
    const org = env.server.organization({
      wallet: env.spec,
      auth: { userId: ALICE },
    }) as CantonPrivyOrganization<Auth>;
    const ticket = await org.propose({
      kind: "party",
      partyHint: "acme",
      ttlMs: HOUR,
    });
    await approveOutside(env, ticket.intentId, [ALICE, BOB]);
    const resume = () =>
      org.resumeByIntent({
        intentId: ticket.intentId,
        loadTicket: async () => ticket,
      });
    await expect(resume()).rejects.toMatchObject({
      safeContext: { partyPending: true },
    });
    await expect(resume()).resolves.toMatchObject({
      status: { state: "claimed" },
    });
    env.partyLedger.parties.add(`acme::${env.key.fingerprint}`);
    await expect(resume()).resolves.toMatchObject({
      status: { state: "executed" },
    });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it("completes from a verified webhook delivery, once: a repeated delivery answers claimed", async () => {
    const env = await setup();
    const org = organization(env);
    const store = ticketStore();
    const ticket = await proposeRaw(org);
    store.save(ticket);
    await approveOutside(env, ticket.intentId, [ALICE, BOB]);

    const event = deliver("intent.executed", ticket.intentId, "executed");
    expect(event).toMatchObject({ type: "intent.executed" });
    const intentId = "intentId" in event ? event.intentId : "";
    await expect(
      org.resumeByIntent({ intentId, loadTicket: store.loadTicket }),
    ).resolves.toMatchObject({
      found: true,
      status: { state: "executed", kind: "transaction" },
    });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);

    // Privy retries a delivery it thinks was lost.
    await expect(
      org.resumeByIntent({ intentId, loadTicket: store.loadTicket }),
    ).resolves.toEqual({
      found: true,
      ticket: expect.objectContaining({ intentId }),
      status: { state: "claimed" },
    });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("completes from a sweep over listIntents, which also closes an expired proposal (no intent.expired webhook)", async () => {
    const env = await setup();
    const org = organization(env);
    const store = ticketStore();
    const executed = await proposeRaw(
      org,
      "00a100000000000000000000000000000000000000000000000000000000000000",
    );
    const expiring = await proposeRaw(
      org,
      "00a200000000000000000000000000000000000000000000000000000000000000",
    );
    store.save(executed);
    store.save(expiring);
    await approveOutside(env, executed.intentId, [ALICE, CAROL]);
    // The second one expires unapproved at Privy, which sends no webhook for it.
    env.privy.intents.get(expiring.intentId)!.status = "expired";

    const results = await sweep(org, store.loadTicket);
    expect(results).toHaveLength(2);
    expect(results).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          status: expect.objectContaining({
            state: "executed",
            kind: "transaction",
          }),
        }),
        expect.objectContaining({
          status: { state: "expired", code: "SIGNING_REQUEST_EXPIRED" },
        }),
      ]),
    );
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);

    // The next run finds both claimed: nothing executes or closes twice.
    const again = await sweep(org, store.loadTicket);
    expect(again.map((result) => "status" in result && result.status)).toEqual([
      { state: "claimed" },
      { state: "claimed" },
    ]);
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("concurrent status and resumeByIntent execute it once", async () => {
    const env = await setup();
    const org = organization(env);
    const store = ticketStore();
    const ticket = await proposeRaw(org);
    store.save(ticket);
    await approveOutside(env, ticket.intentId, [ALICE, BOB]);

    const [byStatus, byDelivery, bySweep] = await Promise.allSettled([
      org.status(ticket),
      org.resumeByIntent({
        intentId: ticket.intentId,
        loadTicket: store.loadTicket,
      }),
      org.resumeByIntent({
        intentId: ticket.intentId,
        loadTicket: store.loadTicket,
      }),
    ]);
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    const states = [
      byStatus.status === "fulfilled" ? byStatus.value.state : "thrown",
      ...[byDelivery, bySweep].map((result) =>
        result.status === "fulfilled" && result.value.found
          ? result.value.status.state
          : "thrown",
      ),
    ];
    expect(states.filter((state) => state === "executed")).toHaveLength(1);
    // The resumes that lost the race answer claimed; status, which has no such answer, throws -32002.
    expect(
      [byDelivery, bySweep].every(
        (result) =>
          result.status === "fulfilled" &&
          result.value.found &&
          ["executed", "claimed"].includes(result.value.status.state),
      ),
    ).toBe(true);
    if (byStatus.status === "rejected") {
      expect(byStatus.reason).toMatchObject({ rpcCode: -32002 });
    }
  });

  it("still counts the current signers' approvals before it acts on an executed intent", async () => {
    const env = await setup();
    const org = organization(env);
    const store = ticketStore();
    const ticket = await proposeRaw(org);
    store.save(ticket);
    // Privy reports it executed with one member and a stranger: not the threshold of current members.
    const stored = env.privy.intents.get(ticket.intentId)!;
    stored.signers = new Set([ALICE, MALLORY]);
    stored.status = "executed";
    stored.signatureHex = `0x${await env.key.signHex(ticket.prepared.payloadHex)}`;

    const event = deliver("intent.executed", ticket.intentId, "executed");
    await expect(
      org.resumeByIntent({
        intentId: "intentId" in event ? event.intentId : "",
        loadTicket: store.loadTicket,
      }),
    ).resolves.toMatchObject({
      found: true,
      status: { state: "failed", code: "STATE_CONFLICT" },
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("reports an intent.failed with Privy's 400 as PRIVY_POLICY_DENIED", async () => {
    const env = await setup();
    const org = organization(env);
    const store = ticketStore();
    const ticket = await proposeRaw(org);
    store.save(ticket);
    const stored = env.privy.intents.get(ticket.intentId)!;
    stored.status = "failed";
    stored.actionStatusCode = 400;
    const event = deliver("intent.failed", ticket.intentId, "failed");
    expect(event).toMatchObject({ type: "intent.failed" });
    await expect(
      org.resumeByIntent({
        intentId: ticket.intentId,
        loadTicket: store.loadTicket,
      }),
    ).resolves.toMatchObject({
      status: { state: "failed", code: "PRIVY_POLICY_DENIED" },
    });
  });

  it("answers found: false for an intent the app holds no ticket for, asking Privy nothing", async () => {
    const env = await setup();
    const org = organization(env);
    env.privy.adapter.getIntent.mockClear();
    await expect(
      org.resumeByIntent({
        intentId: "intent-404",
        loadTicket: async () => null,
      }),
    ).resolves.toEqual({ found: false });
    expect(env.privy.adapter.getIntent).not.toHaveBeenCalled();
  });

  it("never echoes a delivery's values into its errors", async () => {
    const env = await setup();
    const org = organization(env);
    const secret = "whsec-and-payload-0123456789";
    const malformed = await org
      .resumeByIntent({
        intentId: `intent-1 ${secret}`,
        loadTicket: async () => null,
      })
      .catch((error: unknown) => error);
    expect(malformed).toBeInstanceOf(CantonPrivyError);
    expect(malformed).toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(errorText(malformed)).not.toContain(secret);

    const ticket = await proposeRaw(org);
    const another = await org
      .resumeByIntent({
        intentId: `intent-${secret}`,
        loadTicket: async () => ticket,
      })
      .catch((error: unknown) => error);
    expect(another).toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(errorText(another)).not.toContain(secret);
  });
});

describe("a sweep", () => {
  const BACKUP: PrivyKeyQuorumOwner = {
    keyQuorumId: "kq-backup",
    threshold: 1,
    userIds: [DAVE],
    authorizationPublicKeysDer: [],
  };
  const adopting = "if a change was just approved, resume its ticket";

  it("goes on past a proposal whose action is no longer declared, which only a reject closes", async () => {
    const env = await setup();
    const store = ticketStore();
    const approved = await proposeRaw(organization(env));
    store.save(approved);
    const offerCid =
      "00d100000000000000000000000000000000000000000000000000000000000000";
    env.ledger.read.mockImplementation(async (input) =>
      input.requestMethod === "get"
        ? { offset: 5 }
        : [
            {
              contractEntry: {
                JsActiveContract: {
                  createdEvent: {
                    contractId: offerCid,
                    createArgument: {
                      mint: {
                        executeBefore: new Date(
                          env.now() + 48 * HOUR,
                        ).toISOString(),
                      },
                    },
                  },
                },
              },
            },
          ],
    );
    const accept: Cip103Command = {
      ExerciseCommand: {
        templateId:
          "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
        contractId: offerCid,
        choice: "MintOffer_Accept",
        choiceArgument: {
          extraArgs: { context: { values: {} }, meta: { values: {} } },
        },
      },
    };
    const retired = await organization(env).propose({
      kind: "transaction",
      action: { type: "mintOffer.accept", contractId: offerCid },
      submission: { commands: [accept] },
      ttlMs: HOUR,
    });
    store.save(retired);
    await approveOutside(env, approved.intentId, [ALICE, BOB]);

    // A deploy that no longer declares the offer's action.
    const narrowed = env.server.organization({
      wallet: env.spec,
      partyId: env.partyId,
      actions: ["transfer"],
      auth: { userId: "job" },
    }) as CantonPrivyOrganization<Auth>;
    // The listing is newest first: the refused proposal comes before the approved one.
    await expect(sweep(narrowed, store.loadTicket)).resolves.toMatchObject([
      { intentId: retired.intentId, code: "POLICY_DENIED" },
      { status: { state: "executed", kind: "transaction" } },
    ]);
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    // It answers the same on every sweep, never closed by itself, until it is rejected.
    await expect(sweep(narrowed, store.loadTicket)).resolves.toMatchObject([
      { code: "POLICY_DENIED" },
      { status: { state: "claimed" } },
    ]);
    await expect(narrowed.reject(retired)).resolves.toMatchObject({
      state: "rejected",
    });
  });

  it("cannot list after a signers change executed with no delivery, until the stored ticket's status adopts it", async () => {
    const env = await setup();
    const store = ticketStore();
    const stale = organization(env, env.quorum, ALICE);
    const signers = await stale.propose({
      kind: "signers",
      to: { userIds: [ALICE, CAROL, DAVE], threshold: 2 },
      ttlMs: HOUR,
    });
    store.save(signers);
    await approveOutside(env, signers.intentId, [ALICE, CAROL]);

    await expect(
      sweep(organization(env), store.loadTicket),
    ).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message: expect.stringContaining(adopting) as string,
    });
    const adopted = await organization(env).status(signers);
    if (adopted.state !== "executed" || adopted.kind !== "signers") {
      throw new Error("not adopted");
    }
    const current = organization(env, adopted.keyQuorum);
    const fresh = await proposeRaw(current);
    store.save(fresh);
    const results = await sweep(current, store.loadTicket);
    expect(results).toContainEqual(
      expect.objectContaining({
        ticket: expect.objectContaining({ intentId: fresh.intentId }),
        status: expect.objectContaining({ state: "pending" }),
      }),
    );
    expect(results.filter((result) => "code" in result)).toEqual([]);
  });

  it("cannot list after an additional-signers change executed with no delivery, until the stored ticket's status adopts it", async () => {
    const env = await setup({ appKeyMember: false });
    env.privy.addQuorum(BACKUP);
    const store = ticketStore();
    const change = await organization(env, env.quorum, ALICE).propose({
      kind: "change",
      change: { type: "additionalSigners", signers: [BACKUP] },
      ttlMs: HOUR,
    });
    store.save(change);
    await approveOutside(env, change.intentId, [ALICE, BOB]);

    await expect(
      sweep(organization(env), store.loadTicket),
    ).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message: expect.stringContaining(adopting) as string,
    });
    await expect(organization(env).status(change)).resolves.toMatchObject({
      state: "executed",
      kind: "change",
      change: { type: "additionalSigners", signers: [BACKUP] },
    });
    const current = env.server.organization({
      wallet: { ...env.spec, additionalSignerIds: [BACKUP.keyQuorumId] },
      partyId: env.partyId,
      auth: { userId: "job" },
    }) as CantonPrivyOrganization<Auth>;
    const results = await sweep(current, store.loadTicket);
    expect(results.filter((result) => "code" in result)).toEqual([]);
  });

  it("skips an intent the SDK did not make (a raw sign of bytes, a key quorum delete)", async () => {
    const env = await setup();
    const store = ticketStore();
    const org = organization(env);
    const ticket = await proposeRaw(org);
    store.save(ticket);
    const { adapter } = env.privy;
    const list = adapter.listIntentPage.getMockImplementation()!;
    adapter.listIntentPage.mockImplementation(async (query) => {
      const page = await list(query);
      const { intentType, resourceId } = query;
      return intentType === "RAW_SIGN" || intentType === "KEY_QUORUM"
        ? {
            ...page,
            intents: [
              {
                intentId: `foreign-${intentType}`,
                intentType: "OTHER",
                privyIntentType: intentType,
                resourceId,
                status: "pending",
                expiresAtMs: env.now() + HOUR,
                createdAtMs: env.now(),
              },
              ...page.intents,
            ],
          }
        : page;
    });
    const ids: string[] = [];
    let cursor: string | undefined;
    do {
      const page = await org.listIntents({
        includeSuperseded: true,
        ...(cursor !== undefined ? { cursor } : {}),
      });
      ids.push(...page.intents.map((intent) => intent.intentId));
      cursor = page.next;
    } while (cursor !== undefined);
    expect(ids).toEqual([ticket.intentId]);
    // A listing that names another type than the one asked for is still refused.
    adapter.listIntentPage.mockResolvedValueOnce({
      intents: [
        {
          intentId: "foreign",
          intentType: "OTHER",
          privyIntentType: "RPC",
          resourceId: "org-wallet",
          status: "pending",
          expiresAtMs: env.now() + HOUR,
          createdAtMs: env.now(),
        },
      ],
    });
    await expect(org.listIntents()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
    });
  });
});

describe("intents opened under old signers", () => {
  /** Replaces Bob by Dave through the facade, with the reject of the old intents failing at Privy (cleanup only). */
  async function replaceBob(env: OrganizationEnv) {
    const org = organization(env, env.quorum, ALICE);
    const signers = await org.propose({
      kind: "signers",
      to: { userIds: [ALICE, CAROL, DAVE], threshold: 2 },
      ttlMs: HOUR,
    });
    await org.approve(signers, { userId: ALICE, jwt: JWTS[ALICE] as string });
    env.privy.adapter.rejectIntent.mockRejectedValue(new Error("415"));
    const adopted = await org.approve(signers, {
      userId: CAROL,
      jwt: JWTS[CAROL] as string,
    });
    expect(adopted).toMatchObject({
      state: "executed",
      kind: "signers",
      supersededIntentIds: [],
    });
    env.privy.adapter.rejectIntent.mockReset();
    const current =
      adopted.state === "executed" && adopted.kind === "signers"
        ? adopted.keyQuorum
        : env.quorum;
    return { signers, current };
  }

  it("are flagged (omitted by default), never listed for a member, and closed by the sweep", async () => {
    const env = await setup();
    const store = ticketStore();
    const old = await proposeRaw(organization(env));
    store.save(old);
    const { current } = await replaceBob(env);
    const org = organization(env, current);
    const fresh = await proposeRaw(
      org,
      "00b100000000000000000000000000000000000000000000000000000000000000",
    );
    store.save(fresh);

    // Privy still holds the old proposal pending (it does not close intents on a quorum change).
    expect(env.privy.intents.get(old.intentId)?.status).toBe("pending");
    const visible = await org.listIntents();
    expect(visible.intents.map((intent) => intent.intentId)).toEqual([
      fresh.intentId,
    ]);
    expect(visible.intents[0]).toMatchObject({
      kind: "signature",
      status: "pending",
      approvals: 0,
      required: 2,
      pendingMemberIds: ["alice", "carol", "dave"],
      superseded: false,
    });
    const all = await org.listIntents({ includeSuperseded: true });
    expect(
      all.intents.map(({ intentId, superseded }) => [intentId, superseded]),
    ).toEqual([
      [fresh.intentId, false],
      [old.intentId, true],
    ]);
    // Counted against the current signers, canonically: Bob (removed) has nothing to approve, Dave has the fresh one.
    await expect(
      org.listIntents({ pendingMemberId: BOB }),
    ).resolves.toMatchObject({ intents: [] });
    await expect(
      org.listIntents({ pendingMemberId: "dave" }),
    ).resolves.toMatchObject({ intents: [{ intentId: fresh.intentId }] });

    // The sweep closes the old proposal in the replay store, then rejects it at Privy.
    await expect(
      org.resumeByIntent({
        intentId: old.intentId,
        loadTicket: store.loadTicket,
      }),
    ).resolves.toMatchObject({
      status: { state: "failed", code: "STATE_CONFLICT" },
    });
    expect(env.privy.intents.get(old.intentId)?.status).toBe("rejected");
    await expect(
      org.resumeByIntent({
        intentId: old.intentId,
        loadTicket: store.loadTicket,
      }),
    ).resolves.toMatchObject({ status: { state: "claimed" } });
    // The fresh proposal is untouched.
    await expect(
      org.resumeByIntent({
        intentId: fresh.intentId,
        loadTicket: store.loadTicket,
      }),
    ).resolves.toMatchObject({ status: { state: "pending" } });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("stay closed when the reject at Privy fails too: the replay claim is the guarantee", async () => {
    const env = await setup();
    const store = ticketStore();
    const old = await proposeRaw(organization(env));
    store.save(old);
    const { current } = await replaceBob(env);
    const org = organization(env, current);
    env.privy.adapter.rejectIntent.mockRejectedValue(new Error("415"));
    await expect(
      org.resumeByIntent({
        intentId: old.intentId,
        loadTicket: store.loadTicket,
      }),
    ).resolves.toMatchObject({
      status: { state: "failed", code: "STATE_CONFLICT" },
    });
    expect(env.privy.intents.get(old.intentId)?.status).toBe("pending");
    // The remaining old members still approve it at Privy, which signs: it never executes.
    await approveOutside(env, old.intentId, [ALICE, CAROL]);
    await expect(
      org.resumeByIntent({
        intentId: old.intentId,
        loadTicket: store.loadTicket,
      }),
    ).resolves.toMatchObject({ status: { state: "claimed" } });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("surface a cancellation during the cleanup reject, and a retry reads them closed", async () => {
    const env = await setup();
    const store = ticketStore();
    const old = await proposeRaw(organization(env));
    store.save(old);
    const { current } = await replaceBob(env);
    const org = organization(env, current);
    const controller = new AbortController();
    env.privy.adapter.rejectIntent.mockImplementationOnce(async () => {
      controller.abort();
      throw new Error("aborted");
    });
    await expect(
      org.resumeByIntent({
        intentId: old.intentId,
        loadTicket: store.loadTicket,
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    await expect(
      org.resumeByIntent({
        intentId: old.intentId,
        loadTicket: store.loadTicket,
      }),
    ).resolves.toMatchObject({ status: { state: "claimed" } });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });
});

describe("approvals by signature and with MFA", () => {
  it("approves with a member's signature of approvalRequest, telling the actor hook the named member and the credential", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    const request = await org.approvalRequest(ticket);
    expect(request).toMatchObject({
      intentId: ticket.intentId,
      input: {
        version: 1,
        method: "POST",
        intent_id: ticket.intentId,
        timestamp: env.now(),
        body: { params: { hash: `0x${ticket.prepared.payloadHex}` } },
      },
      signBeforeMs: env.now() + 5 * 60_000,
    });
    const signature = fakeApprovalSignature(
      ALICE,
      ticket.intentId,
      request.input.timestamp,
    );
    await expect(
      org.approve(ticket, {
        userId: ALICE,
        signature,
        timestamp: request.input.timestamp,
      }),
    ).resolves.toMatchObject({ state: "pending", approvals: 1, required: 2 });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenLastCalledWith(
      expect.objectContaining({
        intentId: ticket.intentId,
        signature: { signature, timestamp: request.input.timestamp },
      }),
    );
    expect(env.authorizeActor).toHaveBeenCalledWith(
      expect.objectContaining({
        action: "approve",
        // Canonical: without did:privy:.
        approver: { kind: "user", userId: "alice", credential: "signature" },
      }),
    );
    expect(JSON.stringify(env.authorizeActor.mock.calls)).not.toContain(
      signature,
    );
    // Bob approves with his token and MFA token: the threshold is met and the proposal executes.
    await expect(
      org.approve(ticket, {
        userId: BOB,
        jwt: JWTS[BOB] as string,
        mfaToken: "mfa-token-bob",
      }),
    ).resolves.toMatchObject({ state: "executed", kind: "transaction" });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenLastCalledWith(
      expect.objectContaining({
        userJwt: JWTS[BOB],
        mfaToken: "mfa-token-bob",
      }),
    );
  });

  it("refuses a stale or malformed signature, a non-member, and an MFA token without a JWT, before Privy is asked", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    const request = await org.approvalRequest(ticket);
    env.privy.adapter.authorizeIntent.mockClear();
    const timestamp = request.input.timestamp;
    const signature = fakeApprovalSignature(ALICE, ticket.intentId, timestamp);
    const refusals = [
      { userId: ALICE, signature, timestamp: timestamp - 6 * 60_000 },
      { userId: ALICE, signature: "not base64!", timestamp },
      // A signature approval names its member, who must be one.
      { signature, timestamp },
      { userId: MALLORY, signature, timestamp },
      { userId: ALICE, signature, timestamp, jwt: JWTS[ALICE] },
      { userId: ALICE, mfaToken: "mfa" },
      { authorizationKey: true, userId: ALICE },
    ];
    for (const approval of refusals) {
      const error = await org
        .approve(ticket, approval as never)
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
      expect(errorText(error)).not.toContain(signature);
    }
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("tells the actor hook the app's key approves", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await org.approve(ticket, { authorizationKey: true });
    expect(env.authorizeActor).toHaveBeenCalledWith(
      expect.objectContaining({
        action: "approve",
        approver: { kind: "authorization-key" },
      }),
    );
  });

  it("builds the request for a party and a signers proposal, and refuses one for an intent no longer pending", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const party = await env.server
      .organization({ wallet: env.spec, auth: { userId: ALICE } })
      .propose({ kind: "party", partyHint: "acme", ttlMs: HOUR });
    const partyRequest = await env.server
      .organization({ wallet: env.spec, auth: { userId: ALICE } })
      .approvalRequest(party);
    expect(partyRequest.input).toMatchObject({
      method: "POST",
      body: {
        params: {
          hash: `0x${(party as CantonPrivyOrganizationTransactionTicket).prepared.payloadHex}`,
        },
      },
    });
    const signers = await org.propose({
      kind: "signers",
      to: { userIds: [ALICE, CAROL, DAVE], threshold: 2 },
      ttlMs: HOUR,
    });
    await expect(org.approvalRequest(signers)).resolves.toMatchObject({
      input: {
        method: "PATCH",
        body: { authorization_threshold: 2, user_ids: [ALICE, CAROL, DAVE] },
      },
    });
    // A rejected signers change: Privy's intent is no longer pending.
    await org.reject(signers);
    await expect(org.approvalRequest(signers)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
    // A rejected transaction is closed at the backend too: -32002 before Privy is asked.
    const ticket = await proposeRaw(org);
    await org.reject(ticket);
    env.privy.adapter.intentAuthorizationRequest.mockClear();
    await expect(org.approvalRequest(ticket)).rejects.toMatchObject({
      rpcCode: -32002,
    });
    expect(env.privy.adapter.intentAuthorizationRequest).not.toHaveBeenCalled();
  });

  it("refuses an approval request whose body signs another hash", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    const original =
      env.privy.adapter.intentAuthorizationRequest.getMockImplementation()!;
    env.privy.adapter.intentAuthorizationRequest.mockImplementationOnce(
      async (input) => {
        const answer = await original(input);
        return {
          ...answer,
          request: {
            ...answer.request,
            input: {
              ...answer.request.input,
              body: { params: { hash: `0x${"ab".repeat(34)}` } },
            },
          },
        };
      },
    );
    await expect(org.approvalRequest(ticket)).rejects.toMatchObject({
      code: "SIGNER_PARTY_MISMATCH",
    });
  });
});

describe("signCantonPrivyOrganizationApproval (/browser)", () => {
  async function prepared() {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    const request = await org.approvalRequest(ticket);
    // What verifyCantonPrivyOrganizationTicket returns, reduced to what the signer reads.
    const verified = {
      kind: "transaction",
      intentId: ticket.intentId,
      hashHex: ticket.prepared.payloadHex,
      expiresAtMs: Date.parse(ticket.prepared.expiresAt),
    } as unknown as CantonPrivyOrganizationTicketCheck;
    // The intent's request as the member reads it from (fake) Privy, not as the server relayed it.
    const stored = env.privy.intents.get(ticket.intentId);
    if (!stored) throw new Error("no intent");
    const intentRequest = {
      method: "POST",
      url: `https://privy.test/v1/wallets/${stored.walletId}/raw_sign`,
      body: { params: { hash: stored.hashHex } },
      requestExpiry: String(stored.expiresAtMs),
    };
    return { env, org, ticket, request, verified, intentRequest };
  }

  /** What a page passes besides the request: the verified ticket, the intent as read from Privy and its own app ID. */
  const checked = (
    verified: CantonPrivyOrganizationTicketCheck,
    intentRequest: CantonPrivyOrganizationIntentRequest,
  ) => ({ verified, intentRequest, appId: PAGE_APP_ID });

  it("verify, sign, relay only the signature: the server approves with it", async () => {
    const { env, org, ticket, request, verified, intentRequest } =
      await prepared();
    const generateAuthorizationSignature = vi.fn(
      async (input: {
        readonly intent_id: string;
        readonly timestamp: number;
      }) => ({
        signature: fakeApprovalSignature(
          ALICE,
          input.intent_id,
          input.timestamp,
        ),
      }),
    );
    const approval = await signCantonPrivyOrganizationApproval({
      userId: ALICE,
      request: JSON.parse(JSON.stringify(request)),
      ...checked(verified, intentRequest),
      generateAuthorizationSignature,
      now: env.now,
    });
    expect(Object.keys(approval).sort()).toEqual([
      "signature",
      "timestamp",
      "userId",
    ]);
    expect(generateAuthorizationSignature).toHaveBeenCalledWith(request.input);
    await expect(org.approve(ticket, approval)).resolves.toMatchObject({
      state: "pending",
      approvals: 1,
    });
  });

  it("refuses a signature approval without a userId before signing", async () => {
    const { env, request, verified, intentRequest } = await prepared();
    const generateAuthorizationSignature = vi.fn(async () => ({
      signature: "c2ln",
    }));
    for (const userId of [undefined, "", "two words"]) {
      await expect(
        signCantonPrivyOrganizationApproval({
          ...(userId !== undefined ? { userId } : {}),
          request,
          ...checked(verified, intentRequest),
          generateAuthorizationSignature,
          now: env.now,
        } as never),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(generateAuthorizationSignature).not.toHaveBeenCalled();
  });

  it("reports a member cancelling Privy's prompt or MFA as USER_REJECTED, and a Privy failure as its code", async () => {
    const { env, request, verified, intentRequest } = await prepared();
    const cases: readonly [unknown, Record<string, unknown>][] = [
      [
        Object.assign(new Error("x"), { code: "mfa_canceled" }),
        { code: "USER_REJECTED", safeContext: { declinedIn: "privy-mfa" } },
      ],
      [
        Object.assign(new Error("MFA canceled"), { type: "client_error" }),
        { code: "USER_REJECTED", safeContext: { declinedIn: "privy-mfa" } },
      ],
      [
        Object.assign(new Error("x"), { code: 4001 }),
        {
          code: "USER_REJECTED",
          safeContext: { declinedIn: "app-sign-wrapper" },
        },
      ],
      [
        Object.assign(new Error("x"), { code: "mfa_required" }),
        { code: "PRIVY_MFA_REQUIRED", retryable: false },
      ],
      [new Error("network down"), { code: "PRIVY_SIGNING_FAILED" }],
    ];
    for (const [thrown, expected] of cases) {
      const error: unknown = await signCantonPrivyOrganizationApproval({
        userId: ALICE,
        request,
        ...checked(verified, intentRequest),
        generateAuthorizationSignature: vi.fn(async () => {
          throw thrown;
        }),
        now: env.now,
      }).catch((caught: unknown) => caught);
      expect(error).toMatchObject({ ...expected, outcome: "not-submitted" });
    }
  });

  it("signs nothing for another intent, another hash, or an expired request", async () => {
    const { env, request, verified, intentRequest } = await prepared();
    const generateAuthorizationSignature = vi.fn(async () => ({
      signature: "c2ln",
    }));
    const attempt = (
      requestValue: unknown,
      verifiedValue: unknown = verified,
      now = env.now,
    ) =>
      signCantonPrivyOrganizationApproval({
        userId: ALICE,
        request: requestValue,
        ...checked(
          verifiedValue as CantonPrivyOrganizationTicketCheck,
          intentRequest,
        ),
        generateAuthorizationSignature,
        now,
      });
    await expect(
      attempt({ ...request, intentId: "intent-other" }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      attempt(request, { ...verified, intentId: "intent-other" }),
    ).rejects.toMatchObject({
      code: "SIGNER_PARTY_MISMATCH",
      safeContext: { reason: "intent" },
    });
    await expect(
      attempt({
        ...request,
        input: {
          ...request.input,
          body: { params: { hash: `0x${"ab".repeat(34)}` } },
        },
      }),
    ).rejects.toMatchObject({
      code: "SIGNER_PARTY_MISMATCH",
      safeContext: { reason: "hash" },
    });
    await expect(
      attempt(request, verified, () => request.signBeforeMs),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    await expect(attempt({ nonsense: true })).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    expect(generateAuthorizationSignature).not.toHaveBeenCalled();
  });

  it("signs nothing when the relayed request's URL, body or app ID differs from the intent read from Privy", async () => {
    const { env, request, verified, intentRequest } = await prepared();
    const generateAuthorizationSignature = vi.fn(async () => ({
      signature: "c2ln",
    }));
    const attempt = (requestValue: unknown) =>
      signCantonPrivyOrganizationApproval({
        userId: ALICE,
        request: requestValue,
        ...checked(verified, intentRequest),
        generateAuthorizationSignature,
        now: env.now,
      });
    const tampered = (input: Record<string, unknown>) => ({
      ...request,
      input: { ...request.input, ...input },
    });
    await expect(
      attempt(
        tampered({
          url: "https://privy.test/v1/wallets/other-wallet/raw_sign",
        }),
      ),
    ).rejects.toMatchObject({
      code: "SIGNER_PARTY_MISMATCH",
      safeContext: { reason: "request" },
    });
    // Same hash, one more field: the hash check alone would let it through.
    await expect(
      attempt(
        tampered({
          body: {
            params: { hash: intentRequest.body.params.hash },
            extra: true,
          },
        }),
      ),
    ).rejects.toMatchObject({
      code: "SIGNER_PARTY_MISMATCH",
      safeContext: { reason: "request" },
    });
    await expect(
      attempt(
        tampered({
          headers: { ...request.input.headers, "privy-app-id": "other-app" },
        }),
      ),
    ).rejects.toMatchObject({
      code: "SIGNER_PARTY_MISMATCH",
      safeContext: { reason: "app" },
    });
    expect(generateAuthorizationSignature).not.toHaveBeenCalled();
    await expect(attempt(request)).resolves.toMatchObject({
      userId: ALICE,
      signature: "c2ln",
      timestamp: request.input.timestamp,
    });
    expect(generateAuthorizationSignature).toHaveBeenCalledOnce();
  });

  it("maps a member cancelling Privy's prompt to a not-submitted refusal", async () => {
    const { env, request, verified, intentRequest } = await prepared();
    const error = await signCantonPrivyOrganizationApproval({
      userId: ALICE,
      request,
      ...checked(verified, intentRequest),
      generateAuthorizationSignature: async () => {
        throw new Error("User exited the modal");
      },
      now: env.now,
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({ outcome: "not-submitted" });
  });
});

describe("signature approvals attributed after relay", () => {
  async function signed(
    env: OrganizationEnv,
    ticket: { intentId: string },
    signer: string,
  ) {
    const timestamp = env.now();
    return {
      signature: fakeApprovalSignature(signer, ticket.intentId, timestamp),
      timestamp,
    };
  }

  it("rejects a pending intent and closes its operation when Privy counts another member than the one named", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    // Copilot's race: Alice is named (and the actor hook judges Alice), but the signature relayed is Bob's.
    const bobs = await signed(env, ticket, BOB);
    const error: unknown = await org
      .approve(ticket, { userId: ALICE, ...bobs })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      category: "not-allowed",
      outcome: "not-submitted",
      safeContext: {
        intentId: ticket.intentId,
        operationId: ticket.prepared.operationId,
        intentStatus: "rejected",
        rejected: true,
        closed: true,
      },
    });
    expect(errorText(error)).not.toContain(bobs.signature);
    expect(JSON.stringify((error as CantonPrivyError).safeContext)).not.toMatch(
      /alice|bob/u,
    );
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("rejected");
    // Closed in the replay store: no later status or approval executes it.
    await org.status(ticket).catch(() => undefined);
    await org
      .approve(ticket, { userId: BOB, jwt: JWTS[BOB] as string })
      .catch(() => undefined);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("never executes a transaction whose final approval Privy counted as another member's, though Privy signed it", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string });
    // Carol is named, Bob's signature meets the threshold: Privy signs, and returns the signature to the SDK.
    const error: unknown = await org
      .approve(ticket, { userId: CAROL, ...(await signed(env, ticket, BOB)) })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { intentStatus: "executed", rejected: false, closed: true },
    });
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("executed");
    // The SDK holds Privy's signature but never submits it, now or on a later resume.
    await org.status(ticket).catch(() => undefined);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("treats a race that shows two new members as a mismatch (fail safe)", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    const original = env.privy.adapter.authorizeIntent.getMockImplementation()!;
    // Bob's token approval lands at Privy between the read and Alice's own (correct) signature.
    env.privy.adapter.authorizeIntent.mockImplementationOnce(async (input) => {
      await original({
        intentId: ticket.intentId,
        userJwt: JWTS[BOB] as string,
      });
      return original(input);
    });
    await expect(
      org.approve(ticket, {
        userId: ALICE,
        ...(await signed(env, ticket, ALICE)),
      }),
    ).rejects.toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      safeContext: { closed: true },
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("closes the operation when the reject fails, without asking the actor hook for close", async () => {
    const env = await setup({
      authorizeActor: (input) => input.action !== "close",
    });
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    env.privy.adapter.rejectIntent.mockRejectedValueOnce(new Error("503"));
    await expect(
      org.approve(ticket, {
        userId: ALICE,
        ...(await signed(env, ticket, BOB)),
      }),
    ).rejects.toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { intentStatus: "pending", rejected: false, closed: true },
    });
    // The close follows from the backend's hold, never from the hook's `close` (which refuses every close here).
    expect(env.authorizeActor).not.toHaveBeenCalledWith(
      expect.objectContaining({ action: "close" }),
    );
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("(A) never executes a misattributed final approval later, though the actor hook refuses close", async () => {
    const env = await setup({
      authorizeActor: (input) => input.action !== "close",
    });
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string });
    await expect(
      org.approve(ticket, {
        userId: CAROL,
        ...(await signed(env, ticket, BOB)),
      }),
    ).rejects.toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { intentStatus: "executed", closed: true },
    });
    await org.status(ticket).catch(() => undefined);
    await organization(env, env.quorum, "job")
      .status(ticket)
      .catch(() => undefined);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("(B) decides the approval even when the caller aborts after Privy's answer: nothing executes later", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string });
    const controller = new AbortController();
    const original = env.privy.adapter.authorizeIntent.getMockImplementation()!;
    env.privy.adapter.authorizeIntent.mockImplementationOnce(async (input) => {
      const answer = await original(input);
      controller.abort();
      return answer;
    });
    await expect(
      org.approve(
        ticket,
        { userId: CAROL, ...(await signed(env, ticket, BOB)) },
        { signal: controller.signal },
      ),
    ).rejects.toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { intentStatus: "executed", closed: true },
    });
    await org.status(ticket).catch(() => undefined);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  /** An `authorizeIntent` that waits for `release()` before Privy counts the approval, as a slow request does. */
  function slowAuthorize(env: OrganizationEnv) {
    const original = env.privy.adapter.authorizeIntent.getMockImplementation()!;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let settled = false;
    let input: unknown;
    env.privy.adapter.authorizeIntent.mockImplementationOnce(async (given) => {
      input = given;
      await gate;
      try {
        return await original(given);
      } finally {
        settled = true;
      }
    });
    return {
      release,
      input: () => input,
      settled: () => settled,
    };
  }

  it("(D) keeps the hold while an aborted approval is still at Privy, then refuses it once Privy counts another member", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string });
    const slow = slowAuthorize(env);
    const controller = new AbortController();
    const approving = org.approve(
      ticket,
      { userId: CAROL, ...(await signed(env, ticket, BOB)) },
      { signal: controller.signal },
    );
    await vi.waitFor(() => expect(slow.input()).toBeDefined());
    // The held approval's request is never given the caller's signal: it settles only once Privy answered.
    expect(slow.input()).not.toHaveProperty("signal");
    controller.abort();
    await expect(approving).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      outcome: "unknown",
    });
    // Privy has counted nobody yet: the hold stays undecided (not released on a read that shows nobody new).
    await expect(org.status(ticket)).resolves.toMatchObject({
      state: "pending",
      approvals: 1,
    });
    // Privy now counts Bob (named as Carol), which meets the threshold and signs.
    slow.release();
    await vi.waitFor(() => expect(slow.settled()).toBe(true));
    // Decided in the background once the request settled: the mismatch is recorded and the operation closed.
    await vi.waitFor(async () =>
      expect(await org.status(ticket).catch((e: unknown) => e)).toBeInstanceOf(
        CantonPrivyError,
      ),
    );
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("executed");
    await organization(env, env.quorum, "job")
      .status(ticket)
      .catch(() => undefined);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("(D) releases the hold of an aborted approval once Privy counted exactly the named member", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string });
    const slow = slowAuthorize(env);
    const controller = new AbortController();
    const approving = org.approve(
      ticket,
      { userId: BOB, ...(await signed(env, ticket, BOB)) },
      { signal: controller.signal },
    );
    await vi.waitFor(() => expect(slow.input()).toBeDefined());
    controller.abort();
    await expect(approving).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    slow.release();
    await vi.waitFor(async () =>
      expect(await org.status(ticket).catch((e: unknown) => e)).toMatchObject({
        state: "executed",
      }),
    );
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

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

  it("(E) holds the next approval of the intent until an aborted signature approval's request settled and was attributed", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    const slow = slowAuthorize(env);
    const controller = new AbortController();
    // Alice's own signature, named as Alice: correct, but slow to reach Privy.
    const approving = org.approve(
      ticket,
      { userId: ALICE, ...(await signed(env, ticket, ALICE)) },
      { signal: controller.signal },
    );
    await vi.waitFor(() => expect(slow.input()).toBeDefined());
    controller.abort();
    await expect(approving).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      outcome: "unknown",
    });
    // Bob's token approval in the same process waits: it is not counted while Alice's request may still count.
    const calls = env.privy.adapter.authorizeIntent.mock.calls.length;
    const bobs = org.approve(ticket, {
      userId: BOB,
      jwt: JWTS[BOB] as string,
    });
    expect(await settledSoon(bobs)).toBe(false);
    expect(env.privy.adapter.authorizeIntent.mock.calls.length).toBe(calls);
    // Privy counts Alice; her hold is released, then Bob's approval meets the threshold and executes.
    slow.release();
    await expect(bobs).resolves.toMatchObject({ state: "executed" });
    const intent = env.privy.intents.get(ticket.intentId);
    expect(intent?.status).toBe("executed");
    expect([...(intent?.signers ?? [])].sort()).toEqual([ALICE, BOB].sort());
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("(E) holds a party's next approval the same way: the party is allocated, not closed", async () => {
    const env = await setup();
    const org = env.server.organization({
      wallet: env.spec,
      auth: { userId: ALICE },
    }) as CantonPrivyOrganization<Auth>;
    const party = await org.propose({
      kind: "party",
      partyHint: "acme",
      ttlMs: HOUR,
    });
    const slow = slowAuthorize(env);
    const controller = new AbortController();
    const approving = org.approve(
      party,
      { userId: ALICE, ...(await signed(env, party, ALICE)) },
      { signal: controller.signal },
    );
    await vi.waitFor(() => expect(slow.input()).toBeDefined());
    controller.abort();
    await expect(approving).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    const bobs = org.approve(party, { userId: BOB, jwt: JWTS[BOB] as string });
    expect(await settledSoon(bobs)).toBe(false);
    slow.release();
    await expect(bobs).resolves.toMatchObject({ state: "executed" });
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it("(C) refuses a concurrent status while the approval is held, then never executes the misattributed one", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string });
    const original = env.privy.adapter.authorizeIntent.getMockImplementation()!;
    let concurrent: unknown;
    env.privy.adapter.authorizeIntent.mockImplementationOnce(async (input) => {
      const answer = await original(input);
      // Privy's intent.executed webhook arrives before the approving call has its answer.
      concurrent = await organization(env, env.quorum, "job")
        .status(ticket)
        .catch((caught: unknown) => caught);
      return answer;
    });
    await expect(
      org.approve(ticket, {
        userId: CAROL,
        ...(await signed(env, ticket, BOB)),
      }),
    ).rejects.toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { closed: true },
    });
    expect(concurrent).toMatchObject({
      code: "STATE_CONFLICT",
      retryable: true,
      outcome: "not-submitted",
    });
    await org.status(ticket).catch(() => undefined);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("keeps the operation held when the mismatch close fails: nothing executes, outcome not-submitted", async () => {
    const store = createInMemoryCantonPrivyReplayStore();
    let failMismatch = true;
    const env = await setup({
      replayStore: {
        claim: async (input) => {
          if (
            failMismatch &&
            input.operationId.endsWith(":attribution:mismatch")
          ) {
            throw new Error("connection reset");
          }
          return store.claim(input);
        },
        isClaimed: (input) => store.isClaimed!(input),
      },
    });
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string });
    const error: unknown = await org
      .approve(ticket, { userId: CAROL, ...(await signed(env, ticket, BOB)) })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { closed: false },
    });
    failMismatch = false;
    await expect(org.status(ticket)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      outcome: "not-submitted",
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("releases the hold when Privy refused the signature without counting anyone, so the member can approve again", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    env.privy.adapter.authorizeIntent.mockRejectedValueOnce(
      new Error("401 invalid authorization signature"),
    );
    await expect(
      org.approve(ticket, {
        userId: ALICE,
        ...(await signed(env, ticket, ALICE)),
      }),
    ).rejects.toMatchObject({ code: "PRIVY_UNAVAILABLE" });
    await expect(
      org.approve(ticket, {
        userId: ALICE,
        ...(await signed(env, ticket, ALICE)),
      }),
    ).resolves.toMatchObject({ state: "pending" });
    await expect(
      org.approve(ticket, { userId: BOB, ...(await signed(env, ticket, BOB)) }),
    ).resolves.toMatchObject({ state: "executed" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses a signature approval before relay when the replay store has no isClaimed", async () => {
    const claims = new Set<string>();
    const env = await setup({
      replayStore: {
        claim: async ({ operationId }) => {
          if (claims.has(operationId)) return false;
          claims.add(operationId);
          return true;
        },
      },
    });
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await expect(
      org.approve(ticket, {
        userId: ALICE,
        ...(await signed(env, ticket, ALICE)),
      }),
    ).rejects.toMatchObject({ outcome: "not-submitted" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    // A token approval needs no hold.
    await expect(
      org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string }),
    ).resolves.toMatchObject({ state: "pending" });
  });

  it("refuses a party whose approval Privy counted as another member's: nothing is allocated", async () => {
    const env = await setup();
    const org = env.server.organization({
      wallet: env.spec,
      auth: { userId: ALICE },
    }) as CantonPrivyOrganization<Auth>;
    const party = await org.propose({
      kind: "party",
      partyHint: "acme",
      ttlMs: HOUR,
    });
    await org.approve(party, { userId: ALICE, jwt: JWTS[ALICE] as string });
    await expect(
      org.approve(party, { userId: CAROL, ...(await signed(env, party, BOB)) }),
    ).rejects.toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      safeContext: { intentStatus: "executed", closed: true },
    });
    await org.status(party).catch(() => undefined);
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("accepts the named member in either form, with or without did:privy:", async () => {
    const env = await setup();
    const org = organization(env, env.quorum, ALICE);
    const ticket = await proposeRaw(org);
    await expect(
      org.approve(ticket, {
        userId: "alice",
        ...(await signed(env, ticket, ALICE)),
      }),
    ).resolves.toMatchObject({ state: "pending", approvals: 1 });
    await expect(
      org.approve(ticket, { userId: BOB, ...(await signed(env, ticket, BOB)) }),
    ).resolves.toMatchObject({ state: "executed", kind: "transaction" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });
});

describe("organizationAction wire (backend)", () => {
  async function wire(env: OrganizationEnv, params: Record<string, unknown>) {
    return env.backend.handle(
      {
        protocol: "canton-privy-rpc",
        version: 1,
        op: "organizationAction",
        account: { partyId: env.partyId, publicKeyDer: env.key.publicKeyDer },
        params,
      },
      { userId: "job" },
    );
  }
  const operation = (ticket: CantonPrivyOrganizationTransactionTicket) => ({
    operationId: ticket.prepared.operationId,
    requestId: ticket.prepared.requestId,
    bindingToken: ticket.prepared.bindingToken,
  });

  it("passes approve's approver to the actor hook, and refuses a malformed one or one on another action", async () => {
    const env = await setup();
    const ticket = await proposeRaw(organization(env));
    const approved = await wire(env, {
      action: "approve",
      approver: { kind: "user", userId: ALICE, credential: "token" },
      ...operation(ticket),
    });
    expect(approved.body).toMatchObject({ result: { action: "approve" } });
    expect(env.authorizeActor).toHaveBeenLastCalledWith(
      expect.objectContaining({
        action: "approve",
        approver: { kind: "user", userId: ALICE, credential: "token" },
      }),
    );
    // A signature approval names its member too.
    const signed = await wire(env, {
      action: "approve",
      approver: { kind: "user", userId: ALICE, credential: "signature" },
      ...operation(ticket),
    });
    expect(signed.body).toMatchObject({ result: { action: "approve" } });
    expect(env.authorizeActor).toHaveBeenLastCalledWith(
      expect.objectContaining({
        action: "approve",
        approver: { kind: "user", userId: ALICE, credential: "signature" },
      }),
    );
    for (const params of [
      { action: "approve", approver: { kind: "user" }, ...operation(ticket) },
      {
        action: "approve",
        approver: { kind: "user", userId: ALICE },
        ...operation(ticket),
      },
      {
        action: "approve",
        approver: { kind: "signature" },
        ...operation(ticket),
      },
      {
        action: "approve",
        approver: { kind: "user", userId: ALICE, credential: "password" },
        ...operation(ticket),
      },
      {
        action: "approve",
        approver: { kind: "user", userId: ALICE, credential: "token" },
        reason: "attribution-mismatch",
        ...operation(ticket),
      },
      {
        action: "approve",
        approver: { kind: "user", userId: "two words", credential: "token" },
        ...operation(ticket),
      },
      {
        action: "approve",
        approver: { kind: "authorization-key", userId: ALICE },
        ...operation(ticket),
      },
      {
        action: "reject",
        approver: { kind: "authorization-key" },
        ...operation(ticket),
      },
    ]) {
      expect((await wire(env, params)).body).toMatchObject({
        error: { code: -32602 },
      });
    }
  });

  it("closes a live pending operation only once the organization's signers changed, without asking the actor", async () => {
    const env = await setup({
      authorizeActor: (input) => input.action !== "close",
    });
    const ticket = await proposeRaw(organization(env));
    const close = () =>
      wire(env, {
        action: "close",
        ...operation(ticket),
        payloadHex: ticket.prepared.payloadHex,
        intentStatus: "pending",
      });
    expect((await close()).body).toMatchObject({ error: { code: -32602 } });
    env.declare({ ...env.quorum, userIds: [ALICE, CAROL, DAVE] });
    expect((await close()).body).toMatchObject({
      result: { action: "close" },
    });
    expect(env.authorizeActor).not.toHaveBeenCalledWith(
      expect.objectContaining({ action: "close" }),
    );
    // Closed for good: a second close finds the claim.
    expect((await close()).body).toMatchObject({ error: { code: -32002 } });
  });
  it("holds, releases and closes a signature approval only through its hold", async () => {
    const env = await setup({
      authorizeActor: (input) => input.action !== "close",
    });
    const ticket = await proposeRaw(organization(env));
    const signature = { kind: "user", userId: ALICE, credential: "signature" };
    const mismatch = (attempt: number) =>
      wire(env, {
        action: "close",
        reason: "attribution-mismatch",
        approver: signature,
        attempt,
        ...operation(ticket),
        payloadHex: ticket.prepared.payloadHex,
        intentStatus: "pending",
      });
    // No hold, no release or mismatch close; a token or a non-member is never held.
    expect(
      (
        await wire(env, {
          action: "release",
          approver: signature,
          attempt: 0,
          ...operation(ticket),
        })
      ).body,
    ).toMatchObject({ error: { code: -32602 } });
    expect((await mismatch(0)).body).toMatchObject({ error: { code: -32602 } });
    for (const approver of [
      { kind: "user", userId: ALICE, credential: "token" },
      { kind: "authorization-key" },
      { kind: "user", userId: MALLORY, credential: "signature" },
    ]) {
      expect(
        (await wire(env, { action: "hold", approver, ...operation(ticket) }))
          .body,
      ).toMatchObject({ error: { code: -32602 } });
    }
    expect(
      (
        await wire(env, {
          action: "hold",
          approver: signature,
          ...operation(ticket),
        })
      ).body,
    ).toMatchObject({ result: { action: "hold", attempt: 0 } });
    // Held and undecided: a second attempt is refused, and so is a release of an attempt never held.
    expect(
      (
        await wire(env, {
          action: "hold",
          approver: signature,
          ...operation(ticket),
        })
      ).body,
    ).toMatchObject({
      error: { data: { attribution: "pending", submitted: false } },
    });
    expect(
      (
        await wire(env, {
          action: "release",
          approver: signature,
          attempt: 1,
          ...operation(ticket),
        })
      ).body,
    ).toMatchObject({ error: { code: -32602 } });
    expect(
      (
        await wire(env, {
          action: "release",
          approver: signature,
          attempt: 0,
          ...operation(ticket),
        })
      ).body,
    ).toMatchObject({ result: { action: "release" } });
    expect(
      (
        await wire(env, {
          action: "hold",
          approver: signature,
          ...operation(ticket),
        })
      ).body,
    ).toMatchObject({ result: { attempt: 1 } });
    // The mismatch close needs no hook (it refuses every close here), and records the mismatch for good.
    expect((await mismatch(1)).body).toMatchObject({
      result: { action: "close" },
    });
    expect(
      (
        await wire(env, {
          action: "hold",
          approver: signature,
          ...operation(ticket),
        })
      ).body,
    ).toMatchObject({ error: { code: -32002 } });
  });
});
