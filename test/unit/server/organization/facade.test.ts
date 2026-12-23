/**
 * `server.organization(spec)` for every ticket kind, the ticket format (golden vectors in test/vectors/tickets/) and
 * the internal derivations (test/vectors/derivations/).
 */
import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { verifyCantonPrivyOrganizationTicket } from "../../../../src/browser.js";
import { deriveCantonPrivyStableId } from "../../../../src/index.js";
import type {
  CantonPrivyOrganizationSignersActorInput,
  CantonPrivyOrganizationTicket,
  PrivyKeyQuorumOwner,
} from "../../../../src/server.js";
import { canonicalCantonPublicKey } from "../../../../src/internal/keys.js";
import { managedWalletExternalId } from "../../../../src/server/managed/wallet.js";
import { parseOrganizationPartyTicket } from "../../../../src/server/organization/party.js";
import { parseSignersTicket } from "../../../../src/server/organization/signers-intent.js";
import { parseChangeTicket } from "../../../../src/server/organization/change.js";
import { parseMessageTicket } from "../../../../src/server/organization/message.js";
import {
  ORGANIZATION_TICKET_FIELDS,
  organizationTicketKind,
  parseOrganizationTicket,
} from "../../../../src/server/organization/ticket.js";
import type { OrganizationContext } from "../../../../src/server/organization/wallet.js";
import {
  ALICE,
  BOB,
  CAROL,
  HOUR,
  JWTS,
  NOW,
  setup,
  appCommand,
  type Auth,
  type OrganizationEnv,
} from "../../../support/privy-organization.js";
import { TEST_PARTICIPANT_UID } from "../../../support/topology.js";

const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const DAVE = "did:privy:dave";

const mintOffer = (
  contractId = "00d100000000000000000000000000000000000000000000000000000000000000",
) => ({
  ExerciseCommand: {
    templateId: MINT_OFFER,
    contractId,
    choice: "MintOffer_Accept",
    choiceArgument: {
      extraArgs: { context: { values: {} }, meta: { values: {} } },
    },
  },
});

interface TicketVector {
  readonly context: {
    readonly walletId: string;
    readonly audience: string;
    readonly partyId: string;
    readonly publicKeyDer: string;
    readonly keyQuorum: PrivyKeyQuorumOwner;
    /** The wallet's Privy policies (a change ticket's policy must be one). */
    readonly policyIds?: readonly string[];
  };
  readonly ticket: CantonPrivyOrganizationTicket;
}

const VECTORS = new URL("../../../vectors/", import.meta.url);

function ticketVectors(): readonly (readonly [string, TicketVector])[] {
  const directory = new URL("tickets/", VECTORS);
  return readdirSync(directory)
    .filter((name) => name.endsWith(".json"))
    .sort()
    .map((name) => {
      const text = readFileSync(new URL(name, directory), "utf8");
      return [name, JSON.parse(text) as TicketVector] as const;
    });
}

/** Decodes a stored ticket with the parser of its kind, as every facade call does first. */
function decode(vector: TicketVector): CantonPrivyOrganizationTicket {
  const { context } = vector;
  const org = {
    wallet: { walletId: context.walletId },
    audience: context.audience,
    account: { partyId: context.partyId, publicKeyDer: context.publicKeyDer },
    spec: { keyQuorum: context.keyQuorum, policyIds: context.policyIds ?? [] },
  } as unknown as OrganizationContext;
  switch (organizationTicketKind(vector.ticket)) {
    case "transaction":
      return parseOrganizationTicket(vector.ticket, org);
    case "party":
      return parseOrganizationPartyTicket(vector.ticket, org);
    case "signers":
      return parseSignersTicket(
        vector.ticket,
        org as unknown as Parameters<typeof parseSignersTicket>[1],
        false,
      );
    case "change":
      return parseChangeTicket(
        vector.ticket,
        org as unknown as Parameters<typeof parseChangeTicket>[1],
      );
    case "message":
      return parseMessageTicket(vector.ticket, org);
  }
}

/** The structure of a JSON value: every key path, in order, with its value's type. */
function shape(value: unknown, path = ""): string[] {
  if (Array.isArray(value)) {
    return [
      `${path}:array`,
      ...(value.length > 0 ? shape(value[0], `${path}[]`) : []),
    ];
  }
  if (typeof value === "object" && value !== null) {
    return Object.entries(value).flatMap(([key, item]) =>
      shape(item, `${path}.${key}`),
    );
  }
  return [`${path}:${typeof value}`];
}

/** The `state` in a ticket's binding token, as the member's browser and the server read it. */
function tokenState(ticket: CantonPrivyOrganizationTicket): unknown {
  if (ticket.kind !== "transaction" && ticket.kind !== "party") return null;
  const body = ticket.prepared.bindingToken.split(".")[1] as string;
  return (
    JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as {
      readonly state: unknown;
    }
  ).state;
}

describe("organization tickets (golden vectors)", () => {
  it("has a vector of every kind, and each kind's field order is frozen", () => {
    expect(ticketVectors().map(([name]) => name)).toEqual([
      "change-additional-signers.json",
      "change-owner-recovered.json",
      "change-owner.json",
      "change-policy-owner.json",
      "change-policy.json",
      "change-rule-delete.json",
      "change-rule-update.json",
      "change.json",
      "message.json",
      "party.json",
      "signers.json",
      "transaction-action.json",
      "transaction-raw.json",
    ]);
    // Stored proposals carry this format: change it only with a new ticket version.
    expect(ORGANIZATION_TICKET_FIELDS).toEqual({
      transaction: [
        "version",
        "kind",
        "walletId",
        "intentId",
        "action",
        "prepared",
      ],
      party: ["version", "kind", "walletId", "intentId", "prepared"],
      signers: ["version", "kind", "walletId", "intentId", "from", "to"],
      change: [
        "version",
        "kind",
        "walletId",
        "intentId",
        "from",
        "change",
        "recovered",
      ],
      message: [
        "version",
        "kind",
        "walletId",
        "intentId",
        "partyId",
        "message",
      ],
    });
  });

  it.each(ticketVectors())(
    "decodes %s and encodes it back exactly (fields, order and values)",
    (_name, vector) => {
      const decoded = decode(vector);
      expect(decoded.version).toBe(1);
      // The app stores JSON.stringify(ticket), so decoding must round-trip to exactly the stored text.
      expect(JSON.stringify(decoded)).toBe(JSON.stringify(vector.ticket));
      expect(Object.keys(decoded)).toEqual(
        ORGANIZATION_TICKET_FIELDS[decoded.kind].filter((field) =>
          Object.hasOwn(decoded, field),
        ),
      );
    },
  );

  it.each(["transaction-raw.json", "transaction-action.json", "party.json"])(
    "%s passes the member's own check of a ticket",
    async (name) => {
      const vector = ticketVectors().find(([file]) => file === name)?.[1];
      if (!vector) throw new Error(`no vector ${name}`);
      const { context, ticket } = vector;
      if (ticket.kind !== "transaction" && ticket.kind !== "party") {
        throw new Error("not a ticket with a prepared operation");
      }
      await expect(
        verifyCantonPrivyOrganizationTicket({
          ticket,
          intent: {
            intentId: ticket.intentId,
            walletId: context.walletId,
            hashHex: ticket.prepared.payloadHex,
          } as never,
          walletId: context.walletId,
          partyId: context.partyId,
          ...(ticket.kind === "party"
            ? { participantUid: TEST_PARTICIPANT_UID }
            : {}),
          now: () => NOW + 1000,
        }),
      ).resolves.toMatchObject({
        kind: ticket.kind,
        intentId: ticket.intentId,
        partyId: context.partyId,
      });
    },
  );

  it("refuses a vector of another version, kind or with an unknown field", () => {
    for (const [, vector] of ticketVectors()) {
      for (const bad of [
        { ...vector.ticket, version: 2 },
        { ...vector.ticket, kind: "other" },
        { ...vector.ticket, extra: true },
      ]) {
        expect(() => decode({ ...vector, ticket: bad as never })).toThrow(
          expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
        );
      }
    }
  });

  it("writes tickets in exactly the vectors' format", async () => {
    const env = await setup({ appKeyMember: false });
    env.ledger.read.mockResolvedValue({
      created: {
        createdEvent: {
          contractId:
            "00d100000000000000000000000000000000000000000000000000000000000000",
          createArgument: {
            mint: {
              executeBefore: new Date(NOW + 48 * HOUR).toISOString(),
            },
          },
        },
      },
    });
    const org = env.server.organization({
      wallet: env.spec,
      partyId: env.partyId,
      auth: { userId: ALICE },
    });
    const fresh: Record<string, CantonPrivyOrganizationTicket> = {
      "transaction-action.json": await org.propose({
        kind: "transaction",
        action: {
          type: "mintOffer.accept",
          contractId:
            "00d100000000000000000000000000000000000000000000000000000000000000",
        },
        submission: {
          commands: [
            mintOffer(
              "00d100000000000000000000000000000000000000000000000000000000000000",
            ),
          ],
        },
      }),
      "transaction-raw.json": await org.propose({
        kind: "transaction",
        submission: {
          commands: [
            appCommand(
              "00d200000000000000000000000000000000000000000000000000000000000000",
            ),
          ],
        },
        ttlMs: HOUR,
      }),
      "signers.json": await org.propose({
        kind: "signers",
        to: { userIds: [ALICE, BOB], threshold: 2 },
        ttlMs: HOUR,
      }),
      "change.json": await org.propose({
        kind: "change",
        change: {
          type: "rule.create",
          policyId: "policy-1",
          rule: {
            name: "Business hours only",
            method: "*",
            action: "ALLOW",
            conditions: [
              {
                field_source: "system",
                field: "current_unix_timestamp",
                operator: "gte",
                value: "1764547200",
              },
            ],
          },
        },
        ttlMs: HOUR,
      }),
      "message.json": await org.propose({
        kind: "message",
        message:
          "Acme owns this party. Challenge 7f3c9a2e-1b4d-4e8f-9a6b-2c5d8e1f0a3b, issued 2026-11-24.",
        ttlMs: HOUR,
      }),
      "party.json": await env.server
        .organization({ wallet: env.spec, auth: { userId: ALICE } })
        .propose({ kind: "party", partyHint: "acme", ttlMs: HOUR }),
    };
    // Every other change variant, each with its own field order.
    const backup: PrivyKeyQuorumOwner = {
      keyQuorumId: "kq-backup",
      threshold: 1,
      userIds: [DAVE],
      authorizationPublicKeysDer: [],
    };
    const next: PrivyKeyQuorumOwner = {
      keyQuorumId: "kq-new",
      threshold: 2,
      userIds: [CAROL, DAVE],
      authorizationPublicKeysDer: [],
    };
    env.privy.addQuorum(backup);
    env.privy.addQuorum(next);
    const rule = {
      name: "Weekdays only",
      method: "*" as const,
      action: "DENY" as const,
      conditions: [
        {
          field_source: "system" as const,
          field: "current_unix_timestamp" as const,
          operator: "lt" as const,
          value: "1764547200",
        },
      ],
    };
    const changes = {
      "change-additional-signers.json": {
        type: "additionalSigners",
        signers: [backup],
      },
      "change-policy.json": {
        type: "policy",
        policyId: "policy-1",
        name: "Organization policy",
        rules: [rule],
      },
      "change-rule-update.json": {
        type: "rule.update",
        policyId: "policy-1",
        ruleId: "rule-1",
        rule,
      },
      "change-rule-delete.json": {
        type: "rule.delete",
        policyId: "policy-1",
        ruleId: "rule-1",
      },
      "change-policy-owner.json": {
        type: "policyOwner",
        policyId: "policy-1",
        to: next,
        confirmOwnerChange: true,
      },
    } as const;
    for (const [name, change] of Object.entries(changes)) {
      fresh[name] = await org.propose({ kind: "change", change, ttlMs: HOUR });
    }
    // An owner change needs every policy owned by its target first.
    env.privy.policyOwners.set("policy-1", next.keyQuorumId);
    fresh["change-owner.json"] = await org.propose({
      kind: "change",
      change: { type: "owner", to: next, confirmOwnerChange: true },
      ttlMs: HOUR,
    });
    const recovered = (await org.recoverChanges()).find(
      (ticket) => ticket.change.type === "owner",
    );
    if (recovered === undefined) throw new Error("no recovered owner change");
    fresh["change-owner-recovered.json"] = recovered;
    for (const [name, vector] of ticketVectors()) {
      expect(shape(fresh[name]), name).toEqual(shape(vector.ticket));
      // Pages and servers refuse a `state` key they do not know, so its keys are frozen like the ticket's.
      expect(
        shape(tokenState(fresh[name] as CantonPrivyOrganizationTicket)),
        name,
      ).toEqual(shape(tokenState(vector.ticket)));
    }
  });
});

describe("internal derivations (golden vectors)", () => {
  const vectors = JSON.parse(
    readFileSync(new URL("derivations/stable-ids.json", VECTORS), "utf8"),
  ) as readonly {
    readonly name: string;
    readonly prefix: string;
    readonly parts: readonly string[];
    readonly id: string;
  }[];

  it.each(vectors.map((vector) => [vector.name, vector] as const))(
    "derives %s exactly",
    (_name, vector) => {
      expect(deriveCantonPrivyStableId(vector.prefix, vector.parts)).toBe(
        vector.id,
      );
      if (vector.prefix === "canton_privy") {
        expect(managedWalletExternalId(vector.parts[0] as string)).toBe(
          vector.id,
        );
      }
    },
  );

  it("finds an organization's wallet by the derived external ID", async () => {
    const env = await setup();
    const expected = vectors.find(
      (vector) =>
        vector.prefix === "canton_privy" &&
        vector.parts[0] === env.spec.resourceKey,
    )?.id;
    expect(expected).toBeDefined();
    await env.server.organization({ wallet: env.spec }).createWallet();
    expect(env.privy.adapter.findWalletByExternalId).toHaveBeenCalledWith(
      expect.objectContaining({ externalId: expected }),
    );
  });
});

describe("server.organization(spec): party proposals", () => {
  const orgFor = (env: OrganizationEnv, userId: string, partyId?: string) =>
    env.server.organization({
      wallet: env.spec,
      ...(partyId !== undefined ? { partyId } : {}),
      auth: { userId },
    });

  it("proposes the party, counts approvals and allocates it on the one that meets the threshold", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await orgFor(env, ALICE).propose({
      kind: "party",
      partyHint: "acme",
    });
    expect(ticket).toMatchObject({ version: 1, kind: "party" });
    if (ticket.kind !== "party") throw new Error("expected a party ticket");
    // The default window: the server's organization.maxPartyTtlMs (72 hours).
    expect(Date.parse(ticket.prepared.expiresAt)).toBe(NOW + 72 * HOUR);
    await expect(orgFor(env, "job").status(ticket)).resolves.toEqual({
      state: "pending",
      approvals: 0,
      required: 2,
      expiresAtMs: NOW + 72 * HOUR,
    });
    await expect(
      orgFor(env, ALICE).approve(ticket, {
        userId: ALICE,
        jwt: JWTS[ALICE] as string,
      }),
    ).resolves.toMatchObject({ state: "pending", approvals: 1 });
    await expect(
      orgFor(env, CAROL).approve(ticket, {
        userId: CAROL,
        jwt: JWTS[CAROL] as string,
      }),
    ).resolves.toEqual({
      state: "executed",
      kind: "party",
      partyId: env.partyId,
      outcome: "created",
    });
    // Proposing again finds the party: nothing is proposed.
    await expect(
      orgFor(env, ALICE, env.partyId).propose({ kind: "party" }),
    ).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      safeContext: { partyId: env.partyId },
    });
  });

  it("takes the hint from the spec's partyId, refuses another, and refuses none", async () => {
    const env = await setup();
    await expect(
      orgFor(env, ALICE, env.partyId).propose({ kind: "party", ttlMs: HOUR }),
    ).resolves.toMatchObject({ kind: "party" });
    await expect(
      orgFor(env, ALICE, env.partyId).propose({
        kind: "party",
        partyHint: "other",
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      orgFor(env, ALICE).propose({ kind: "party" }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("returns a rejection as its terminal state", async () => {
    const env = await setup();
    const ticket = await orgFor(env, ALICE).propose({
      kind: "party",
      partyHint: "acme",
      ttlMs: HOUR,
    });
    await expect(orgFor(env, ALICE).reject(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });
});

describe("server.organization(spec): signers changes", () => {
  type SignersActor = (
    input: CantonPrivyOrganizationSignersActorInput<Auth>,
  ) => boolean;
  /**
   * Each organization bound here acts as its own caller; the server's `policy.organization.actor` answers its signers
   * calls with that caller's `actor` (deny when it has none) and allows every other kind.
   */
  const actors = new Map<string, SignersActor>();
  let callers = 0;
  const orgFor = (
    env: OrganizationEnv,
    actor?: SignersActor,
    keyQuorum?: PrivyKeyQuorumOwner,
  ) => {
    callers += 1;
    const userId = `signers-caller-${String(callers)}`;
    if (actor !== undefined) actors.set(userId, actor);
    env.authorizeActor.mockImplementation((input) =>
      input.kind === "signers"
        ? (actors.get(input.caller.userId)?.(input) ?? false)
        : true,
    );
    return env.server.organization({
      wallet: {
        ...env.spec,
        ...(keyQuorum !== undefined ? { keyQuorum } : {}),
      },
      partyId: env.partyId,
      auth: { userId },
    });
  };

  it("proposes users, keys and threshold, and adopts the change on the approval that meets the threshold", async () => {
    const env = await setup({ appKeyMember: false });
    const actor = vi.fn<SignersActor>(() => true);
    const ticket = await orgFor(env, actor).propose({
      kind: "signers",
      to: { userIds: [ALICE, CAROL, DAVE], threshold: 2 },
    });
    expect(ticket).toMatchObject({
      version: 1,
      kind: "signers",
      to: {
        keyQuorumId: "kq-acme",
        userIds: [ALICE, CAROL, DAVE],
        authorizationPublicKeysDer: [],
        threshold: 2,
      },
    });
    // The default window: 72 hours, Privy's longest intent expiry.
    expect(env.privy.adapter.createKeyQuorumUpdateIntent).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAtMs: NOW + 72 * HOUR }),
    );
    await expect(
      orgFor(env, actor).approve(ticket, {
        userId: ALICE,
        jwt: JWTS[ALICE] as string,
      }),
    ).resolves.toMatchObject({ state: "pending", approvals: 1, required: 2 });
    const executed = await orgFor(env, actor).approve(ticket, {
      userId: BOB,
      jwt: JWTS[BOB] as string,
    });
    expect(executed).toMatchObject({
      state: "executed",
      kind: "signers",
      keyQuorum: { userIds: [ALICE, CAROL, DAVE], threshold: 2 },
      supersededIntentIds: [],
    });
    // The actor hook sees the caller, the party, from and to, with user IDs without did:privy:, and for an approval
    // whose it is, never the token.
    const proposed = actor.mock.calls[0]?.[0];
    expect(proposed).toEqual({
      kind: "signers",
      caller: { userId: expect.stringMatching(/^signers-caller-/u) as unknown },
      account: {
        partyId: env.partyId,
        publicKeyDer: canonicalCantonPublicKey(env.key.publicKeyDer),
      },
      action: "propose",
      walletId: "org-wallet",
      from: {
        userIds: ["alice", "bob", "carol"],
        publicKeysDer: [],
        threshold: 2,
      },
      to: {
        userIds: ["alice", "carol", "dave"],
        publicKeysDer: [],
        threshold: 2,
      },
    });
    expect(Object.isFrozen(proposed)).toBe(true);
    expect(actor).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "signers",
        action: "approve",
        intentId: ticket.intentId,
        approver: { kind: "user", userId: "bob", credential: "token" },
      }),
    );
    expect(JSON.stringify(actor.mock.calls)).not.toContain(JWTS[BOB]);
  });

  it("is denied by default by policy.organization.actor (no answer for signers, false, a throw), before any Privy write", async () => {
    const env = await setup({ appKeyMember: false });
    await expect(
      orgFor(env).propose({
        kind: "signers",
        to: { userIds: [ALICE, CAROL], threshold: 1 },
      }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    await expect(
      orgFor(env, () => {
        throw new Error("secret detail");
      }).propose({
        kind: "signers",
        to: { userIds: [ALICE, CAROL], threshold: 1 },
      }),
    ).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
      message: expect.not.stringContaining("secret") as unknown,
    });
    // Without auth, nothing is asked of the hook or Privy (not even the wallet read the hook's account needs).
    const hookCalls = env.authorizeActor.mock.calls.length;
    const privyReads =
      env.privy.adapter.findWalletByExternalId.mock.calls.length;
    await expect(
      env.server
        .organization({ wallet: env.spec, partyId: env.partyId })
        .propose({
          kind: "signers",
          to: { userIds: [ALICE, CAROL], threshold: 1 },
        }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("auth") as unknown,
    });
    expect(env.authorizeActor).toHaveBeenCalledTimes(hookCalls);
    expect(env.privy.adapter.findWalletByExternalId).toHaveBeenCalledTimes(
      privyReads,
    );
    await expect(
      orgFor(env, () => false).propose({
        kind: "signers",
        to: { userIds: [ALICE, CAROL], threshold: 1 },
      }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(
      env.privy.adapter.createKeyQuorumUpdateIntent,
    ).not.toHaveBeenCalled();
    await expect(
      orgFor(env, () => true).propose({
        kind: "signers",
        to: { userIds: [ALICE], threshold: 1, extra: 1 } as never,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });

  it("passes no account without the spec's partyId, and refuses a function auth there before the hook or Privy", async () => {
    const env = await setup({ appKeyMember: false });
    const actor = vi.fn<SignersActor>(() => false);
    actors.set("no-party", actor);
    env.authorizeActor.mockImplementation((input) =>
      input.kind === "signers"
        ? (actors.get(input.caller.userId)?.(input) ?? false)
        : true,
    );
    await expect(
      env.server
        .organization({ wallet: env.spec, auth: { userId: "no-party" } })
        .propose({
          kind: "signers",
          to: { userIds: [ALICE, CAROL], threshold: 1 },
        }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(actor).toHaveBeenCalledTimes(1);
    expect("account" in (actor.mock.calls[0]?.[0] ?? {})).toBe(false);
    await expect(
      env.server
        .organization({
          wallet: env.spec,
          auth: () => ({ userId: "no-party" }),
        })
        .propose({
          kind: "signers",
          to: { userIds: [ALICE, CAROL], threshold: 1 },
        }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("partyId") as unknown,
    });
    expect(actor).toHaveBeenCalledTimes(1);
    expect(
      env.privy.adapter.createKeyQuorumUpdateIntent,
    ).not.toHaveBeenCalled();
  });

  it("returns a rejected change as its terminal state", async () => {
    const env = await setup({ appKeyMember: false });
    const org = orgFor(env, () => true);
    const ticket = await org.propose({
      kind: "signers",
      to: { userIds: [ALICE, BOB], threshold: 2 },
      ttlMs: HOUR,
    });
    await expect(org.reject(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
    await expect(org.status(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
    env.advance(2 * HOUR);
    const expiring = await org.propose({
      kind: "signers",
      to: { userIds: [ALICE, CAROL], threshold: 2 },
      ttlMs: HOUR,
    });
    env.advance(HOUR + 1);
    await expect(org.status(expiring)).resolves.toEqual({
      state: "expired",
      code: "SIGNING_REQUEST_EXPIRED",
    });
  });

  it("finds a signers change the app holds no ticket for", async () => {
    const env = await setup({ appKeyMember: false });
    const org = orgFor(env, () => true);
    const ticket = await org.propose({
      kind: "signers",
      to: { userIds: [ALICE, BOB], threshold: 1 },
      ttlMs: HOUR,
    });
    await expect(org.recoverSigners()).resolves.toEqual([ticket]);
  });
});
