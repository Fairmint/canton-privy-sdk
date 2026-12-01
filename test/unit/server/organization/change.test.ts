/**
 * `server.organization(spec).propose({ kind: "change" })`: a change of the organization wallet's owner, additional
 * signers, policies and policy rules, approved by the current signers through one Privy intent, judged by the spec's
 * `authorizeChange` (deny by default), and refused before Privy when it would leave the organization unable to sign.
 */
import { describe, expect, it, vi } from "vitest";

import type {
  CantonPrivyOrganizationChange,
  CantonPrivyOrganizationChangeActorInput,
  CantonPrivyOrganizationChangeTicket,
  PrivyKeyQuorumOwner,
  PrivyPolicyRule,
} from "../../../../src/server.js";
import {
  ALICE,
  BOB,
  CAROL,
  HOUR,
  JWTS,
  NOW,
  setup,
  type OrganizationEnv,
} from "../../../support/privy-organization.js";

const DAVE = "did:privy:dave";

const NEW_OWNER: PrivyKeyQuorumOwner = {
  keyQuorumId: "kq-new",
  threshold: 2,
  userIds: [CAROL, DAVE],
  authorizationPublicKeysDer: [],
};

const RULE: PrivyPolicyRule = {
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
};

type Actor = (input: CantonPrivyOrganizationChangeActorInput) => boolean;

const orgFor = (
  env: OrganizationEnv,
  options: {
    readonly authorizeChange?: Actor;
    readonly authorizeSigners?: () => boolean;
    readonly keyQuorum?: PrivyKeyQuorumOwner;
    readonly additionalSignerIds?: readonly string[];
  } = {},
) =>
  env.server.organization({
    wallet: {
      ...env.spec,
      ...(options.keyQuorum !== undefined
        ? { keyQuorum: options.keyQuorum }
        : {}),
      ...(options.additionalSignerIds !== undefined
        ? { additionalSignerIds: options.additionalSignerIds }
        : {}),
    },
    partyId: env.partyId,
    ...(options.authorizeChange !== undefined
      ? { authorizeChange: options.authorizeChange }
      : {}),
    ...(options.authorizeSigners !== undefined
      ? { authorizeSigners: options.authorizeSigners }
      : {}),
  });

const approveAs = (userId: string) => ({
  userId,
  jwt: JWTS[userId] as string,
});

async function propose(
  env: OrganizationEnv,
  change: CantonPrivyOrganizationChange,
  actor: Actor = () => true,
  ttlMs?: number,
): Promise<CantonPrivyOrganizationChangeTicket> {
  const ticket = await orgFor(env, { authorizeChange: actor }).propose({
    kind: "change",
    change,
    ...(ttlMs !== undefined ? { ttlMs } : {}),
  });
  if (ticket.kind !== "change") throw new Error("expected a change ticket");
  return ticket;
}

describe("organization changes: additional signers", () => {
  it("proposes, counts the current signers' approvals and adopts the change on the one that meets the threshold", async () => {
    const env = await setup({ appKeyMember: false });
    const actor = vi.fn<Actor>(() => true);
    const ticket = await propose(
      env,
      { type: "additionalSigners", signerIds: ["kq-backup"] },
      actor,
    );
    expect(ticket).toEqual({
      version: 1,
      kind: "change",
      walletId: "org-wallet",
      intentId: "intent-1",
      from: env.quorum,
      change: { type: "additionalSigners", signerIds: ["kq-backup"] },
    });
    // The default window: 72 hours, Privy's longest intent expiry; the request is the wallet's own update.
    expect(env.privy.adapter.createChangeIntent).toHaveBeenCalledWith(
      expect.objectContaining({
        expiresAtMs: NOW + 72 * HOUR,
        change: {
          type: "wallet.additionalSigners",
          walletId: "org-wallet",
          signerIds: ["kq-backup"],
        },
      }),
    );
    const org = orgFor(env, { authorizeChange: actor });
    await expect(org.status(ticket)).resolves.toEqual({
      state: "pending",
      approvals: 0,
      required: 2,
      expiresAtMs: NOW + 72 * HOUR,
    });
    await expect(org.approve(ticket, approveAs(ALICE))).resolves.toMatchObject({
      state: "pending",
      approvals: 1,
    });
    await expect(org.approve(ticket, approveAs(BOB))).resolves.toEqual({
      state: "executed",
      kind: "change",
      change: { type: "additionalSigners", signerIds: ["kq-backup"] },
      supersededIntentIds: [],
    });
    expect(actor.mock.calls.map(([input]) => input.action)).toEqual([
      "propose",
      "resume",
      "approve",
      "approve",
    ]);
    expect(actor).toHaveBeenCalledWith(
      expect.objectContaining({
        action: "approve",
        approval: { userId: BOB },
        intentId: ticket.intentId,
      }),
      expect.anything(),
    );
    // Once the app stores the new signers, the same ticket answers executed again without asking Privy's wallet.
    await expect(
      orgFor(env, {
        authorizeChange: actor,
        additionalSignerIds: ["kq-backup"],
      }).status(ticket),
    ).resolves.toMatchObject({ state: "executed", kind: "change" });
  });

  it("refuses the wallet's current signers, repeats and too many before Privy is asked", async () => {
    const env = await setup({ appKeyMember: false });
    for (const signerIds of [[], ["kq-a", "kq-a"], ["kq a"]]) {
      await expect(
        propose(env, { type: "additionalSigners", signerIds }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    await expect(
      propose(env, {
        type: "additionalSigners",
        signerIds: Array.from({ length: 17 }, (_, index) => `kq-${index}`),
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
  });
});

describe("organization changes: owner", () => {
  it("refuses an owner change without confirmOwnerChange, to the same quorum, or to a single key", async () => {
    const env = await setup({ appKeyMember: false });
    const refused = [
      { type: "owner", to: NEW_OWNER },
      { type: "owner", to: NEW_OWNER, confirmOwnerChange: false },
      {
        type: "owner",
        to: { ...env.quorum, threshold: 1 },
        confirmOwnerChange: true,
      },
      {
        type: "owner",
        to: {
          keyQuorumId: "kq-key",
          threshold: 1,
          userIds: [],
          authorizationPublicKeysDer: [env.appKey.publicKeyDer],
        },
        confirmOwnerChange: true,
      },
    ];
    for (const change of refused) {
      await expect(
        propose(env, change as unknown as CantonPrivyOrganizationChange),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    await expect(
      propose(env, { type: "owner", to: NEW_OWNER } as never),
    ).rejects.toMatchObject({
      message: expect.stringContaining("confirmOwnerChange") as unknown,
    });
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
  });

  it("moves the wallet to the new owner, returns it to store and supersedes the intents opened under the old one", async () => {
    const env = await setup({ appKeyMember: false });
    env.privy.addQuorum(NEW_OWNER);
    // A transaction proposal opened under the old owner, still pending at Privy.
    env.privy.addIntent({
      intentId: "intent-old",
      walletId: "org-wallet",
      hashHex: "0xab",
      status: "pending",
      expiresAtMs: NOW + HOUR,
    });
    const ticket = await propose(env, {
      type: "owner",
      to: NEW_OWNER,
      confirmOwnerChange: true,
    });
    expect(env.privy.adapter.createChangeIntent).toHaveBeenCalledWith(
      expect.objectContaining({
        change: {
          type: "wallet.owner",
          walletId: "org-wallet",
          keyQuorumId: "kq-new",
        },
      }),
    );
    const org = orgFor(env, {
      authorizeChange: () => true,
      keyQuorum: env.quorum,
    });
    await org.approve(ticket, approveAs(ALICE));
    env.advance(1_000);
    await expect(org.approve(ticket, approveAs(BOB))).resolves.toEqual({
      state: "executed",
      kind: "change",
      change: ticket.change,
      keyQuorum: NEW_OWNER,
      supersededIntentIds: ["intent-old"],
    });
    expect(env.privy.intents.get("intent-old")?.status).toBe("rejected");
    // The app stores the new owner: the ticket answers executed again, and supersedes nothing more.
    await expect(
      orgFor(env, { authorizeChange: () => true, keyQuorum: NEW_OWNER }).status(
        ticket,
      ),
    ).resolves.toMatchObject({
      state: "executed",
      keyQuorum: NEW_OWNER,
      supersededIntentIds: [],
    });
  });

  it("never adopts an owner Privy holds with other members than declared", async () => {
    const env = await setup({ appKeyMember: false });
    env.privy.addQuorum({ ...NEW_OWNER, userIds: [CAROL, DAVE, ALICE] });
    const ticket = await propose(env, {
      type: "owner",
      to: NEW_OWNER,
      confirmOwnerChange: true,
    });
    const org = orgFor(env, {
      authorizeChange: () => true,
      keyQuorum: env.quorum,
    });
    await org.approve(ticket, approveAs(ALICE));
    await expect(org.approve(ticket, approveAs(BOB))).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
    });
  });
});

describe("organization changes: policies and rules", () => {
  it("creates, updates and deletes a rule of the wallet's policy", async () => {
    const env = await setup({ appKeyMember: false });
    const changes: CantonPrivyOrganizationChange[] = [
      { type: "rule.create", policyId: "policy-1", rule: RULE },
      {
        type: "rule.update",
        policyId: "policy-1",
        ruleId: "rule-7",
        rule: RULE,
      },
      { type: "rule.delete", policyId: "policy-1", ruleId: "rule-7" },
      {
        type: "policy",
        policyId: "policy-1",
        name: "Acme treasury",
        rules: [RULE],
      },
    ];
    for (const change of changes) {
      const ticket = await propose(env, change, () => true, HOUR);
      const org = orgFor(env, { authorizeChange: () => true });
      await org.approve(ticket, approveAs(ALICE));
      await expect(org.approve(ticket, approveAs(CAROL))).resolves.toEqual({
        state: "executed",
        kind: "change",
        change,
        supersededIntentIds: [],
      });
    }
    expect(env.privy.appliedChanges.map((change) => change.type)).toEqual([
      "rule.create",
      "rule.update",
      "rule.delete",
      "policy.update",
    ]);
  });

  it("refuses another policy, a policy without rules, malformed rules and a key quorum delete", async () => {
    const env = await setup({ appKeyMember: false });
    const refused: unknown[] = [
      { type: "rule.create", policyId: "policy-other", rule: RULE },
      { type: "policy", policyId: "policy-1", rules: [] },
      { type: "policy", policyId: "policy-1" },
      {
        type: "rule.create",
        policyId: "policy-1",
        rule: { ...RULE, name: "x".repeat(51) },
      },
      {
        type: "rule.create",
        policyId: "policy-1",
        rule: { ...RULE, action: "MAYBE" },
      },
      {
        type: "rule.create",
        policyId: "policy-1",
        rule: { ...RULE, conditions: [] },
      },
      {
        type: "rule.create",
        policyId: "policy-1",
        rule: { ...RULE, conditions: [{ value: Number.NaN }] },
      },
      {
        type: "rule.create",
        policyId: "policy-1",
        rule: { ...RULE, extra: 1 },
      },
      { type: "rule.delete", policyId: "policy-1", ruleId: "rule-1", extra: 1 },
      { type: "deleteKeyQuorum", keyQuorumId: "kq-acme" },
      { type: "keyQuorum.delete", keyQuorumId: "kq-other" },
      { type: "wallet.archive" },
    ];
    for (const change of refused) {
      await expect(
        propose(env, change as CantonPrivyOrganizationChange),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    await expect(
      propose(env, { type: "deleteKeyQuorum" } as never),
    ).rejects.toMatchObject({
      message: expect.stringContaining("no one who can sign") as unknown,
    });
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
  });
});

describe("organization changes: lifecycle", () => {
  it("is denied without the spec's authorizeChange, when it refuses, and never by authorizeSigners alone", async () => {
    const env = await setup({ appKeyMember: false });
    const change: CantonPrivyOrganizationChange = {
      type: "additionalSigners",
      signerIds: ["kq-backup"],
    };
    await expect(
      orgFor(env, { authorizeSigners: () => true }).propose({
        kind: "change",
        change,
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("authorizeChange") as unknown,
    });
    await expect(propose(env, change, () => false)).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
    });
    await expect(
      propose(env, change, () => {
        throw new Error("secret detail");
      }),
    ).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
      message: expect.not.stringContaining("secret") as unknown,
    });
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
    // A ticket proposed with consent: approving, rejecting and reading it are each asked again.
    const ticket = await propose(env, change);
    const denied = orgFor(env, {
      authorizeChange: (input) => input.action === "resume",
    });
    await expect(
      denied.approve(ticket, approveAs(ALICE)),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    await expect(denied.reject(ticket)).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });

  it("returns a rejection and an expiry as terminal states, and caps the window at 72 hours", async () => {
    const env = await setup({ appKeyMember: false });
    const change: CantonPrivyOrganizationChange = {
      type: "rule.delete",
      policyId: "policy-1",
      ruleId: "rule-1",
    };
    await expect(
      propose(env, change, () => true, 72 * HOUR + 1),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      propose(env, change, () => true, 59_999),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    const org = orgFor(env, { authorizeChange: () => true });
    const ticket = await propose(env, change, () => true, HOUR);
    await expect(org.reject(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
    await expect(org.status(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
    await expect(org.reject(ticket)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
    const expiring = await propose(env, change, () => true, HOUR);
    env.advance(HOUR + 1);
    await expect(org.status(expiring)).resolves.toEqual({
      state: "expired",
      code: "SIGNING_REQUEST_EXPIRED",
    });
  });

  it("closes a pending change once the organization's signers changed, and never counts an approval for it", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, {
      type: "additionalSigners",
      signerIds: ["kq-backup"],
    });
    const newSigners = { ...env.quorum, userIds: [ALICE, BOB], threshold: 2 };
    const org = orgFor(env, {
      authorizeChange: () => true,
      keyQuorum: newSigners,
    });
    await expect(org.approve(ticket, approveAs(ALICE))).resolves.toEqual({
      state: "failed",
      code: "STATE_CONFLICT",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("rejected");
  });

  it("refuses a Privy intent that is not the ticket's change, and rejects one created wrong", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, {
      type: "additionalSigners",
      signerIds: ["kq-backup"],
    });
    const stored = env.privy.intents.get(ticket.intentId);
    if (stored === undefined) throw new Error("no intent");
    stored.change = {
      type: "wallet.additionalSigners",
      walletId: "org-wallet",
      signerIds: ["kq-attacker"],
    };
    const org = orgFor(env, { authorizeChange: () => true });
    await expect(org.approve(ticket, approveAs(ALICE))).rejects.toMatchObject({
      code: "SIGNER_PARTY_MISMATCH",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    // An adapter that opens another change than asked: the intent is rejected and no ticket is returned.
    env.privy.adapter.createChangeIntent.mockImplementationOnce(
      async (input) => ({
        intentId: "intent-wrong",
        intentType: "CHANGE",
        privyIntentType: "WALLET",
        resourceId: "org-wallet",
        change: {
          type: "wallet.owner",
          walletId: "org-wallet",
          keyQuorumId: "kq-attacker",
        },
        status: "pending",
        expiresAtMs: input.expiresAtMs,
        createdAtMs: NOW,
        approvals: [],
      }),
    );
    await expect(
      propose(env, { type: "additionalSigners", signerIds: ["kq-other"] }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    expect(env.privy.adapter.rejectIntent).toHaveBeenCalledWith(
      expect.objectContaining({ intentId: "intent-wrong" }),
    );
  });

  it("resumes by intent and hands out the exact request a member signs", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, {
      type: "rule.create",
      policyId: "policy-1",
      rule: RULE,
    });
    const org = orgFor(env, { authorizeChange: () => true });
    const request = await org.approvalRequest(ticket);
    expect(request.input).toMatchObject({
      method: "POST",
      url: "https://privy.test/v1/policies/policy-1/rules",
      body: { name: RULE.name, method: "*", action: "ALLOW" },
    });
    await expect(
      org.resumeByIntent({
        intentId: ticket.intentId,
        loadTicket: () => ticket,
      }),
    ).resolves.toEqual({
      found: true,
      ticket,
      status: {
        state: "pending",
        approvals: 0,
        required: 2,
        expiresAtMs: NOW + 72 * HOUR,
      },
    });
    // A request whose body is not the ticket's change is refused before a member could sign it.
    env.privy.adapter.intentAuthorizationRequest.mockImplementationOnce(
      async ({ intentId, timestamp }) => {
        const intent = await env.privy.adapter.getIntent({ intentId });
        const input = {
          version: 1 as const,
          method: "POST" as const,
          url: "https://privy.test/v1/policies/policy-1/rules",
          body: { ...RULE, action: "DENY" },
          timestamp,
          intent_id: intentId,
          headers: { "privy-app-id": "test-app" },
        };
        return {
          intent,
          request: {
            intentId,
            input,
            payloadBase64: btoa(JSON.stringify(input)),
            signBeforeMs: timestamp + 60_000,
          },
        };
      },
    );
    await expect(org.approvalRequest(ticket)).rejects.toMatchObject({
      code: "SIGNER_PARTY_MISMATCH",
    });
  });

  it("refuses a stored change ticket with another kind's fields or an unknown change", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, {
      type: "additionalSigners",
      signerIds: ["kq-backup"],
    });
    const org = orgFor(env, { authorizeChange: () => true });
    for (const bad of [
      { ...ticket, to: env.quorum },
      { ...ticket, change: { type: "owner", to: NEW_OWNER } },
      { ...ticket, change: { ...ticket.change, extra: true } },
    ]) {
      await expect(org.status(bad as never)).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
  });
});
