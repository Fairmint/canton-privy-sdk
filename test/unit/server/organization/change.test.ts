/**
 * `server.organization(spec).propose({ kind: "change" })`: a change of the organization wallet's owner, additional
 * signers, policies and policy rules, approved by the current signers through one Privy intent, judged by the spec's
 * `policy.organization.actor` (`kind: "change"`, deny by default), and refused before Privy when it would leave the organization unable to sign.
 */
import { describe, expect, it, vi } from "vitest";

import type {
  CantonPrivyOrganizationChange,
  CantonPrivyOrganizationChangeActorInput,
  CantonPrivyOrganizationChangeTicket,
  PrivyIntentRecord,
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
  fakeApprovalSignature,
  setup,
  type Auth,
  type OrganizationEnv,
} from "../../../support/privy-organization.js";

const DAVE = "did:privy:dave";

const NEW_OWNER: PrivyKeyQuorumOwner = {
  keyQuorumId: "kq-new",
  threshold: 2,
  userIds: [CAROL, DAVE],
  authorizationPublicKeysDer: [],
};

const BACKUP: PrivyKeyQuorumOwner = {
  keyQuorumId: "kq-backup",
  threshold: 1,
  userIds: [DAVE],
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

const OTHER: PrivyKeyQuorumOwner = { ...BACKUP, keyQuorumId: "kq-other" };

/** An organization without the app key as a member; Privy also holds the additional signers the tests declare. */
async function setupChanges(): Promise<OrganizationEnv> {
  const env = await setup({ appKeyMember: false });
  env.privy.addQuorum(BACKUP);
  env.privy.addQuorum(OTHER);
  return env;
}

type Actor = (input: CantonPrivyOrganizationChangeActorInput<Auth>) => boolean;

/**
 * Each organization these tests bind acts as its own caller, and the server's `policy.organization.actor` answers a
 * change call with that caller's `actor` (deny when it has none) and allows every other kind.
 */
const actors = new Map<string, Actor>();
let callers = 0;

const orgFor = (
  env: OrganizationEnv,
  options: {
    readonly actor?: Actor;
    readonly keyQuorum?: PrivyKeyQuorumOwner;
    readonly additionalSignerIds?: readonly string[];
  } = {},
) => {
  callers += 1;
  const userId = `change-caller-${String(callers)}`;
  if (options.actor !== undefined) actors.set(userId, options.actor);
  env.authorizeActor.mockImplementation((input) =>
    input.kind === "change"
      ? (actors.get(input.caller.userId)?.(input) ?? false)
      : true,
  );
  return env.server.organization({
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
    auth: { userId },
  });
};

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
  const ticket = await orgFor(env, { actor }).propose({
    kind: "change",
    change,
    ...(ttlMs !== undefined ? { ttlMs } : {}),
  });
  if (ticket.kind !== "change") throw new Error("expected a change ticket");
  return ticket;
}

describe("organization changes: additional signers", () => {
  it("proposes, counts the current signers' approvals and adopts the change on the one that meets the threshold", async () => {
    const env = await setupChanges();
    const actor = vi.fn<Actor>(() => true);
    const ticket = await propose(
      env,
      { type: "additionalSigners", signers: [BACKUP] },
      actor,
    );
    expect(ticket).toEqual({
      version: 1,
      kind: "change",
      walletId: "org-wallet",
      intentId: "intent-1",
      from: env.quorum,
      change: { type: "additionalSigners", signers: [BACKUP] },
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
    const org = orgFor(env, { actor });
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
      change: { type: "additionalSigners", signers: [BACKUP] },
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
        approver: { kind: "user", userId: "bob", credential: "token" }, // without did:privy:
        intentId: ticket.intentId,
      }),
    );
    // Once the app stores the new signers, the same ticket answers executed again without asking Privy's wallet.
    await expect(
      orgFor(env, {
        actor,
        additionalSignerIds: ["kq-backup"],
      }).status(ticket),
    ).resolves.toMatchObject({ state: "executed", kind: "change" });
  });

  it("refuses the wallet's current signers, repeats and too many before Privy is asked", async () => {
    const env = await setupChanges();
    for (const signers of [
      [],
      [BACKUP, BACKUP],
      [{ ...BACKUP, keyQuorumId: "kq a" }],
      [{ keyQuorumId: "kq-backup" }],
      Array.from({ length: 17 }, (_, index) => ({
        ...BACKUP,
        keyQuorumId: `kq-${String(index)}`,
      })),
    ]) {
      await expect(
        propose(env, {
          type: "additionalSigners",
          signers,
        } as CantonPrivyOrganizationChange),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
  });

  it("checks every additional signer against the key quorum Privy holds, on propose and again on approve", async () => {
    const env = await setupChanges();
    const actor = vi.fn<Actor>(() => true);
    // Unknown at Privy, declared with other members, or nesting another quorum: refused before the hook is asked.
    env.privy.addQuorum({
      ...OTHER,
      keyQuorumId: "kq-nested",
      nestedKeyQuorumIds: ["kq-backup"],
    } as PrivyKeyQuorumOwner);
    for (const signer of [
      { ...BACKUP, keyQuorumId: "kq-missing" },
      { ...BACKUP, userIds: [CAROL] },
      { ...BACKUP, threshold: 2, userIds: [CAROL, DAVE] },
      { ...OTHER, keyQuorumId: "kq-nested" },
    ]) {
      await expect(
        propose(env, { type: "additionalSigners", signers: [signer] }, actor),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(actor).not.toHaveBeenCalled();
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
    // The hook judges Privy's membership; a quorum that changes at Privy after the proposal is refused at approve.
    const ticket = await propose(
      env,
      { type: "additionalSigners", signers: [BACKUP] },
      actor,
    );
    expect(actor).toHaveBeenCalledWith(
      expect.objectContaining({
        action: "propose",
        change: { type: "additionalSigners", signers: [BACKUP] },
      }),
    );
    env.privy.addQuorum({ ...BACKUP, userIds: [CAROL] });
    await expect(
      orgFor(env, { actor }).approve(ticket, approveAs(ALICE)),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });
});

describe("organization changes: owner", () => {
  it("refuses an owner change without confirmOwnerChange, to the same quorum, or to a single key", async () => {
    const env = await setupChanges();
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

  it("refuses an owner change while the wallet's policies are not the new owner's, then moves them first", async () => {
    const env = await setupChanges();
    env.privy.addQuorum(NEW_OWNER);
    const ownerChange: CantonPrivyOrganizationChange = {
      type: "owner",
      to: NEW_OWNER,
      confirmOwnerChange: true,
    };
    // The policy is the organization's: the old signers would keep it after the wallet moved.
    await expect(propose(env, ownerChange)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      safeContext: { policyId: "policy-1" },
      message: expect.stringContaining("policyOwner") as unknown,
    });
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
    // The policy first: approved by the organization's signers, the policy's owner now.
    const policyOwner = await propose(env, {
      type: "policyOwner",
      policyId: "policy-1",
      to: NEW_OWNER,
      confirmOwnerChange: true,
    });
    expect(env.privy.adapter.createChangeIntent).toHaveBeenLastCalledWith(
      expect.objectContaining({
        change: {
          type: "policy.owner",
          policyId: "policy-1",
          keyQuorumId: "kq-new",
        },
      }),
    );
    const org = orgFor(env, { actor: () => true });
    await org.approve(policyOwner, approveAs(ALICE));
    await expect(
      org.approve(policyOwner, approveAs(BOB)),
    ).resolves.toMatchObject({ state: "executed", kind: "change" });
    expect(env.privy.policyOwners.get("policy-1")).toBe("kq-new");
    // From now on the organization's signers can no longer change that policy: Privy would ask kq-new.
    await expect(
      propose(env, { type: "rule.create", policyId: "policy-1", rule: RULE }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      safeContext: { policyId: "policy-1" },
    });
    // Then the wallet: allowed now.
    await expect(propose(env, ownerChange)).resolves.toMatchObject({
      kind: "change",
      change: ownerChange,
    });
  });

  it("moves the wallet to the new owner, returns it to store and supersedes the intents opened under the old one", async () => {
    const env = await setupChanges();
    env.privy.addQuorum(NEW_OWNER);
    env.privy.policyOwners.set("policy-1", NEW_OWNER.keyQuorumId);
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
      actor: () => true,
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
    const now = orgFor(env, {
      actor: () => true,
      keyQuorum: NEW_OWNER,
    });
    await expect(now.status(ticket)).resolves.toMatchObject({
      state: "executed",
      keyQuorum: NEW_OWNER,
      supersededIntentIds: [],
    });
    // The new owner governs the wallet's policies too: its own rule change opens.
    await expect(
      now.propose({
        kind: "change",
        change: { type: "rule.create", policyId: "policy-1", rule: RULE },
      }),
    ).resolves.toMatchObject({ kind: "change", from: NEW_OWNER });
  });

  it("refuses a declared owner whose members or threshold are not Privy's, before the hook and the intent", async () => {
    const env = await setupChanges();
    env.privy.policyOwners.set("policy-1", NEW_OWNER.keyQuorumId);
    const actor = vi.fn<Actor>(() => true);
    const change: CantonPrivyOrganizationChange = {
      type: "owner",
      to: NEW_OWNER,
      confirmOwnerChange: true,
    };
    // Privy holds no such quorum.
    await expect(propose(env, change, actor)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      safeContext: { keyQuorumId: "kq-new" },
    });
    // Privy's kq-new has another member than declared (trusted-looking user IDs, someone else's quorum).
    env.privy.addQuorum({ ...NEW_OWNER, userIds: [CAROL, DAVE, ALICE] });
    await expect(propose(env, change, actor)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      safeContext: { keyQuorumId: "kq-new" },
    });
    // And another threshold, or a nested quorum.
    env.privy.addQuorum({ ...NEW_OWNER, threshold: 1 });
    await expect(propose(env, change, actor)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    env.privy.addQuorum({
      ...NEW_OWNER,
      nestedKeyQuorumIds: ["kq-inner"],
    } as PrivyKeyQuorumOwner);
    await expect(propose(env, change, actor)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    // The same for a policy owner change.
    env.privy.policyOwners.set("policy-1", env.quorum.keyQuorumId);
    await expect(
      propose(
        env,
        {
          type: "policyOwner",
          policyId: "policy-1",
          to: NEW_OWNER,
          confirmOwnerChange: true,
        },
        actor,
      ),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(actor).not.toHaveBeenCalled();
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
  });

  it("refuses an approval once Privy's target quorum differs from the ticket's", async () => {
    const env = await setupChanges();
    env.privy.addQuorum(NEW_OWNER);
    env.privy.policyOwners.set("policy-1", NEW_OWNER.keyQuorumId);
    const ticket = await propose(env, {
      type: "owner",
      to: NEW_OWNER,
      confirmOwnerChange: true,
    });
    const org = orgFor(env, { actor: () => true });
    await org.approve(ticket, approveAs(ALICE));
    // kq-new's members changed at Privy since the proposal.
    env.privy.addQuorum({ ...NEW_OWNER, userIds: [CAROL, DAVE, ALICE] });
    env.privy.adapter.authorizeIntent.mockClear();
    await expect(org.approve(ticket, approveAs(BOB))).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("pending");
  });

  it("refuses a policyOwner change without confirmOwnerChange or to the organization's own quorum", async () => {
    const env = await setupChanges();
    env.privy.addQuorum(NEW_OWNER);
    for (const change of [
      { type: "policyOwner", policyId: "policy-1", to: NEW_OWNER },
      {
        type: "policyOwner",
        policyId: "policy-1",
        to: env.quorum,
        confirmOwnerChange: true,
      },
      {
        type: "policyOwner",
        policyId: "policy-other",
        to: NEW_OWNER,
        confirmOwnerChange: true,
      },
    ]) {
      await expect(
        propose(env, change as unknown as CantonPrivyOrganizationChange),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
  });
});

describe("organization changes: policies and rules", () => {
  it("creates, updates and deletes a rule of the wallet's policy", async () => {
    const env = await setupChanges();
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
      const org = orgFor(env, { actor: () => true });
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
    const env = await setupChanges();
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
  it("is judged by policy.organization.actor (kind change): denied by default, when it refuses or throws, and without auth", async () => {
    const env = await setupChanges();
    const change: CantonPrivyOrganizationChange = {
      type: "additionalSigners",
      signers: [BACKUP],
    };
    // The hook allows every other kind: a change is never allowed by a signers or transaction answer.
    await expect(
      orgFor(env).propose({ kind: "change", change }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    await expect(
      env.server
        .organization({ wallet: env.spec, partyId: env.partyId })
        .propose({ kind: "change", change }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("auth") as unknown,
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
      actor: (input) => input.action === "resume",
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
    const env = await setupChanges();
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
    const org = orgFor(env, { actor: () => true });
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
    const env = await setupChanges();
    const ticket = await propose(env, {
      type: "additionalSigners",
      signers: [BACKUP],
    });
    const newSigners = { ...env.quorum, userIds: [ALICE, BOB], threshold: 2 };
    const org = orgFor(env, {
      actor: () => true,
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
    const env = await setupChanges();
    const ticket = await propose(env, {
      type: "additionalSigners",
      signers: [BACKUP],
    });
    const stored = env.privy.intents.get(ticket.intentId);
    if (stored === undefined) throw new Error("no intent");
    stored.change = {
      type: "wallet.additionalSigners",
      walletId: "org-wallet",
      signerIds: ["kq-attacker"],
    };
    const org = orgFor(env, { actor: () => true });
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
      propose(env, { type: "additionalSigners", signers: [OTHER] }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    expect(env.privy.adapter.rejectIntent).toHaveBeenCalledWith(
      expect.objectContaining({ intentId: "intent-wrong" }),
    );
  });

  it("resumes by intent and hands out the exact request a member signs", async () => {
    const env = await setupChanges();
    const ticket = await propose(env, {
      type: "rule.create",
      policyId: "policy-1",
      rule: RULE,
    });
    const org = orgFor(env, { actor: () => true });
    const request = await org.approvalRequest(ticket);
    expect(request.input).toMatchObject({
      method: "POST",
      url: "https://privy.test/v1/policies/policy-1/rules",
      body: { name: RULE.name, method: "*", action: "ALLOW" },
    });
    // approvalRequest asks no hook and needs no auth: the same request, the hook never asked.
    const hookCalls = env.authorizeActor.mock.calls.length;
    await expect(
      env.server
        .organization({ wallet: env.spec, partyId: env.partyId })
        .approvalRequest(ticket),
    ).resolves.toEqual(request);
    expect(env.authorizeActor).toHaveBeenCalledTimes(hookCalls);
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
    const env = await setupChanges();
    const ticket = await propose(env, {
      type: "additionalSigners",
      signers: [BACKUP],
    });
    const org = orgFor(env, { actor: () => true });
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

describe("organization changes: listing, sweep and recovery", () => {
  it("lists pending changes for the members who have not approved them, wallet then policy", async () => {
    const env = await setupChanges();
    const org = orgFor(env, { actor: () => true });
    const signers = await propose(env, {
      type: "additionalSigners",
      signers: [BACKUP],
    });
    const rule = await propose(env, {
      type: "rule.create",
      policyId: "policy-1",
      rule: RULE,
    });
    await org.approve(rule, approveAs(ALICE));
    const seen: { intentId: string; kind: string; pending: string[] }[] = [];
    let cursor: string | undefined;
    do {
      const page = await org.listIntents(
        cursor !== undefined ? { cursor } : {},
      );
      for (const intent of page.intents) {
        seen.push({
          intentId: intent.intentId,
          kind: intent.kind,
          pending: [...intent.pendingMemberIds],
        });
      }
      cursor = page.next;
    } while (cursor !== undefined);
    expect(seen).toEqual([
      {
        intentId: signers.intentId,
        kind: "change",
        pending: ["alice", "bob", "carol"],
      },
      { intentId: rule.intentId, kind: "change", pending: ["bob", "carol"] },
    ]);
    // A member's to-do list walks the same pages: Alice has only the signers change left.
    const alice: string[] = [];
    cursor = undefined;
    do {
      const page = await org.listIntents({
        pendingMemberId: ALICE,
        ...(cursor !== undefined ? { cursor } : {}),
      });
      alice.push(...page.intents.map((intent) => intent.intentId));
      cursor = page.next;
    } while (cursor !== undefined);
    expect(alice).toEqual([signers.intentId]);
    await expect(org.listIntents({ cursor: "p1:" })).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
  });

  it("recovers the pending changes the app holds no ticket for, to resume or reject", async () => {
    const env = await setupChanges();
    env.privy.addQuorum(NEW_OWNER);
    // The propose call failed after Privy created each intent: the app never stored a ticket.
    const failing = () => {
      throw new Error("lost answer");
    };
    env.privy.adapter.createChangeIntent.mockImplementationOnce(
      async (input) => {
        await env.privy.adapter.createChangeIntent.getMockImplementation()!(
          input,
        );
        return failing();
      },
    );
    const org = orgFor(env, { actor: () => true });
    await expect(
      org.propose({
        kind: "change",
        change: {
          type: "policyOwner",
          policyId: "policy-1",
          to: NEW_OWNER,
          confirmOwnerChange: true,
        },
      }),
    ).rejects.toBeDefined();
    const recovered = await org.recoverChanges();
    expect(recovered).toEqual([
      {
        version: 1,
        kind: "change",
        walletId: "org-wallet",
        intentId: "intent-1",
        from: env.quorum,
        change: {
          type: "policyOwner",
          policyId: "policy-1",
          to: NEW_OWNER,
          confirmOwnerChange: true,
        },
        recovered: true,
      },
    ]);
    // Nothing shows the app proposed this owner move: approving it waits for the app's own confirmation.
    const actor = vi.fn<Actor>(() => true);
    const judged = orgFor(env, { actor });
    await expect(
      judged.approve(recovered[0]!, approveAs(ALICE)),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("recovered") as unknown,
    });
    await expect(judged.approvalRequest(recovered[0]!)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    expect(actor).not.toHaveBeenCalled();
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    // Reading it tells the hook it was recovered.
    await judged.status(recovered[0]!);
    expect(actor).toHaveBeenCalledWith(
      expect.objectContaining({ action: "resume", recovered: true }),
    );
    // Once the app confirmed the move itself, the ticket without `recovered` is approved as any other.
    const { recovered: _flag, ...confirmed } = recovered[0]!;
    await expect(
      judged.approve(confirmed, approveAs(ALICE)),
    ).resolves.toMatchObject({ state: "pending", approvals: 1 });
    await expect(org.reject(recovered[0]!)).resolves.toMatchObject({
      state: "rejected",
    });
    expect(env.privy.intents.get("intent-1")?.status).toBe("rejected");
    await expect(org.recoverChanges()).resolves.toEqual([]);
  });

  it("recovers a policy's rule changes, listed under the policy or the rule, and refuses another policy's", async () => {
    const env = await setupChanges();
    const org = orgFor(env, { actor: () => true });
    const created = await propose(env, {
      type: "rule.create",
      policyId: "policy-1",
      rule: RULE,
    });
    const updated = await propose(env, {
      type: "rule.update",
      policyId: "policy-1",
      ruleId: "rule-7",
      rule: RULE,
    });
    const deleted = await propose(env, {
      type: "rule.delete",
      policyId: "policy-1",
      ruleId: "rule-7",
    });
    // An adapter may name a rule update's or delete's rule as its resource, as Privy's resource_id does.
    const list = env.privy.adapter.listIntents.getMockImplementation()!;
    const listed = async (): Promise<PrivyIntentRecord[]> =>
      (await list({
        resourceId: "policy-1",
        status: "pending",
      })) as PrivyIntentRecord[];
    const asRule = (record: PrivyIntentRecord): PrivyIntentRecord =>
      record.intentType === "CHANGE" &&
      (record.change.type === "rule.update" ||
        record.change.type === "rule.delete")
        ? { ...record, resourceId: record.change.ruleId }
        : record;
    env.privy.adapter.listIntents.mockImplementation(
      async ({ resourceId, status, intentType }) =>
        resourceId === "policy-1" && intentType === undefined
          ? (await listed())
              .map(asRule)
              .filter(
                (record) => status === undefined || record.status === status,
              )
          : [],
    );
    expect(
      (await org.recoverChanges()).map((ticket) => ticket.intentId),
    ).toEqual([created.intentId, updated.intentId, deleted.intentId]);
    // A rule change of another policy, or one naming a rule other than its own, is not this policy's listing.
    const [record] = (await listed()).filter(
      (entry) => entry.intentId === updated.intentId,
    );
    if (
      record?.intentType !== "CHANGE" ||
      record.change.type !== "rule.update"
    ) {
      throw new Error("expected the rule update");
    }
    for (const foreign of [
      { ...record, change: { ...record.change, policyId: "policy-other" } },
      { ...record, resourceId: "rule-8" },
      {
        ...record,
        resourceId: "policy-other",
        change: { ...record.change, policyId: "policy-other" },
      },
    ]) {
      env.privy.adapter.listIntents.mockImplementation(
        async ({ resourceId }) => (resourceId === "policy-1" ? [foreign] : []),
      );
      await expect(org.recoverChanges()).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
      });
    }
  });

  it("refuses a policy change when Privy reports the policy owned by anyone but the organization's quorum", async () => {
    const env = await setupChanges();
    for (const owner of [undefined, "kq-someone"]) {
      env.privy.policyOwners.set("policy-1", owner);
      await expect(
        propose(env, {
          type: "policy",
          policyId: "policy-1",
          rules: [RULE],
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.createChangeIntent).not.toHaveBeenCalled();
  });
});

describe("organization changes: a signature approval that could apply the change", () => {
  it("relays a non-final signature, refuses a final one before Privy, and takes the same member's token", async () => {
    const env = await setupChanges();
    const ticket = await propose(env, {
      type: "additionalSigners",
      signers: [BACKUP],
    });
    const org = orgFor(env, { actor: () => true });
    const signatureOf = (userId: string) => {
      const timestamp = env.now();
      return org.approve(ticket, {
        // Named without did:privy:, as Privy lists the member.
        userId: userId.replace(/^did:privy:/u, ""),
        signature: fakeApprovalSignature(userId, ticket.intentId, timestamp),
        timestamp,
      });
    };
    await expect(signatureOf(ALICE)).resolves.toMatchObject({
      state: "pending",
      approvals: 1,
    });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
    const error: unknown = await signatureOf(BOB).catch(
      (caught: unknown) => caught,
    );
    expect(error).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
      safeContext: { intentId: ticket.intentId },
    });
    expect(String((error as Error).message)).toContain("wallet/policy change");
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("pending");
    await expect(org.approve(ticket, approveAs(BOB))).resolves.toMatchObject({
      state: "executed",
      kind: "change",
    });
  });

  it("refuses a misattributed final signature before Privy applies the policy change", async () => {
    const env = await setupChanges();
    const ticket = await propose(env, {
      type: "rule.create",
      policyId: "policy-1",
      rule: RULE,
    });
    const org = orgFor(env, { actor: () => true });
    await org.approve(ticket, approveAs(ALICE));
    const timestamp = env.now();
    env.privy.adapter.authorizeIntent.mockClear();
    await expect(
      org.approve(ticket, {
        userId: CAROL,
        signature: fakeApprovalSignature(BOB, ticket.intentId, timestamp),
        timestamp,
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.appliedChanges).toEqual([]);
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

describe("organization changes: a signature approval whose answer is lost", () => {
  const change: CantonPrivyOrganizationChange = {
    type: "additionalSigners",
    signers: [BACKUP],
  };

  /** Privy counts the approval, `after` runs, then the call fails as `failure` says. */
  function loseAnswer(
    env: OrganizationEnv,
    failure: "lost" | "abort",
    after: () => void = () => undefined,
    controller?: AbortController,
  ) {
    const real = env.privy.adapter.authorizeIntent.getMockImplementation()!;
    env.privy.adapter.authorizeIntent.mockImplementationOnce(
      async (request) => {
        const counted = await real(request);
        after();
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

  for (const failure of ["lost", "abort"] as const) {
    it(`reads the intent again and rejects the change when Privy counted another member's signature (${failure})`, async () => {
      const env = await setupChanges();
      const ticket = await propose(env, change);
      const timestamp = env.now();
      // Alice is named, but the signature is Bob's.
      const bobs = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
      const controller = new AbortController();
      loseAnswer(env, failure, undefined, controller);
      const org = orgFor(env, { actor: () => true });
      const error: unknown = await org
        .approve(
          ticket,
          { userId: ALICE, signature: bobs, timestamp },
          failure === "abort" ? { signal: controller.signal } : undefined,
        )
        .catch((caught: unknown) => caught);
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
      expect(env.privy.adapter.rejectIntent.mock.calls.at(-1)?.[0]).toEqual({
        intentId: ticket.intentId,
      });
      expect(env.privy.intents.get(ticket.intentId)?.status).toBe("rejected");
      // Alice's own approval can no longer meet the threshold on top of Bob's.
      await expect(
        orgFor(env, { actor: () => true }).approve(ticket, approveAs(ALICE)),
      ).resolves.toMatchObject({ state: "rejected" });
      expect(env.privy.intents.get(ticket.intentId)?.signers.has(ALICE)).toBe(
        false,
      );
    });
  }

  it("refuses with an unknown outcome when the intent cannot be read again, and attributes it before the next approval", async () => {
    const env = await setupChanges();
    const ticket = await propose(env, change);
    const timestamp = env.now();
    const bobs = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
    loseAnswer(env, "lost", () => {
      env.privy.adapter.getIntent.mockRejectedValueOnce(new Error("503"));
    });
    const error: unknown = await orgFor(env, { actor: () => true })
      .approve(ticket, { userId: ALICE, signature: bobs, timestamp })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ outcome: "unknown" });
    expect(error).not.toMatchObject({ code: "APPROVAL_ATTRIBUTION_MISMATCH" });
    expect(JSON.stringify(error) + String(error)).not.toContain(bobs);
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("pending");
    const counted = env.privy.adapter.authorizeIntent.mock.calls.length;
    const refused: unknown = await orgFor(env, { actor: () => true })
      .approve(ticket, approveAs(ALICE))
      .catch((caught: unknown) => caught);
    expect(refused).toMatchObject({
      code: "APPROVAL_ATTRIBUTION_MISMATCH",
      outcome: "not-submitted",
      safeContext: { intentStatus: "rejected", rejected: true },
    });
    expect(JSON.stringify(refused) + String(refused)).not.toContain(
      JWTS[ALICE],
    );
    expect(env.privy.adapter.authorizeIntent.mock.calls.length).toBe(counted);
    expect(env.privy.intents.get(ticket.intentId)?.status).toBe("rejected");
  });

  it("keeps the next approval waiting while an aborted signature's request is in flight: a misattributed one is refused, nothing applied", async () => {
    const env = await setupChanges();
    const ticket = await propose(env, change);
    const timestamp = env.now();
    // Alice is named, but the signature is Bob's; the request is slow to reach Privy.
    const bobs = fakeApprovalSignature(BOB, ticket.intentId, timestamp);
    const slow = slowAuthorize(env);
    const controller = new AbortController();
    const approving = orgFor(env, { actor: () => true }).approve(
      ticket,
      { userId: ALICE, signature: bobs, timestamp },
      { signal: controller.signal },
    );
    await vi.waitFor(() => expect(slow.input()).toBeDefined());
    expect(slow.input()).not.toHaveProperty("signal");
    controller.abort();
    await expect(approving).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      outcome: "unknown",
    });
    // Carol's token approval in the same process waits: it is not counted while Bob's request may still count.
    const calls = env.privy.adapter.authorizeIntent.mock.calls.length;
    const carols = orgFor(env, { actor: () => true }).approve(
      ticket,
      approveAs(CAROL),
    );
    expect(await settledSoon(carols)).toBe(false);
    expect(env.privy.adapter.authorizeIntent.mock.calls.length).toBe(calls);
    slow.release();
    await expect(carols).resolves.toMatchObject({ state: "rejected" });
    const intent = env.privy.intents.get(ticket.intentId);
    expect(intent?.status).toBe("rejected");
    expect(intent?.signers.has(CAROL)).toBe(false);
    expect(env.privy.adapter.rejectIntent.mock.calls.at(-1)?.[0]).toEqual({
      intentId: ticket.intentId,
    });
  });

  it("throws the lost answer (outcome unknown) when Privy counted the named member, and the change goes on", async () => {
    const env = await setupChanges();
    const ticket = await propose(env, change);
    const timestamp = env.now();
    loseAnswer(env, "lost");
    await expect(
      orgFor(env, { actor: () => true }).approve(ticket, {
        userId: ALICE,
        signature: fakeApprovalSignature(ALICE, ticket.intentId, timestamp),
        timestamp,
      }),
    ).rejects.toMatchObject({ outcome: "unknown" });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    await expect(
      orgFor(env, { actor: () => true }).approve(ticket, approveAs(CAROL)),
    ).resolves.toMatchObject({ state: "executed", kind: "change" });
  });
});
