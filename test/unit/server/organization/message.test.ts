/** `server.organization(spec).propose({ kind: "message" })`: text signed as the organization's party once approved. */
import { verifyEd25519Signature } from "@fairmint/canton-protocol/signature";
import { describe, expect, it, vi } from "vitest";
import type { CantonPrivyOrganizationTicket } from "../../../../src/server.js";
import { cantonPrivyOrganizationTokenActions } from "../../../../src/server.js";
import { base64ToBytes } from "../../../../src/core/encoding.js";
import { decodeCantonPublicKey } from "../../../../src/internal/keys.js";
import { createEd25519Key } from "../../../support/index.js";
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

const MESSAGE =
  "Acme owns this party. Challenge 7f3c9a2e-1b4d-4e8f-9a6b-2c5d8e1f0a3b, issued 2026-11-24.";

const hex = (text: string) => Buffer.from(text, "utf8").toString("hex");

function orgFor(env: OrganizationEnv, userId: string) {
  return env.server.organization({
    wallet: env.spec,
    partyId: env.partyId,
    auth: { userId },
  });
}

const jwt = (userId: string) => ({ userId, jwt: JWTS[userId] as string });

async function messageTicket(env: OrganizationEnv, message = MESSAGE) {
  const ticket = await orgFor(env, ALICE).propose({ kind: "message", message });
  if (ticket.kind !== "message") throw new Error("expected a message ticket");
  return ticket;
}

describe("server.organization(spec): message proposals", () => {
  it("signs the message once the threshold approves, and returns a signature that verifies against the party's key", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    expect(ticket).toEqual({
      version: 1,
      kind: "message",
      walletId: expect.any(String) as string,
      intentId: expect.any(String) as string,
      partyId: env.partyId,
      message: MESSAGE,
    });
    // One raw-sign intent over exactly the UTF-8 bytes, open for the default 72 hours.
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenCalledWith(
      expect.objectContaining({
        payloadHex: hex(MESSAGE),
        expiresAtMs: NOW + 72 * HOUR,
      }),
    );
    expect(env.policy.authorize).toHaveBeenCalledWith(
      { kind: "message", partyId: env.partyId, message: MESSAGE },
      expect.anything(),
    );
    expect(env.authorizeActor).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "message",
        action: "propose",
        message: MESSAGE,
        account: expect.objectContaining({
          partyId: env.partyId,
        }) as unknown,
      }),
    );

    await expect(
      orgFor(env, ALICE).approve(ticket, jwt(ALICE)),
    ).resolves.toEqual({
      state: "pending",
      approvals: 1,
      required: 2,
      expiresAtMs: NOW + 72 * HOUR,
    });
    const signed = await orgFor(env, BOB).approve(ticket, jwt(BOB));
    if (signed.state !== "executed" || signed.kind !== "message") {
      throw new Error("expected the signature");
    }
    expect(signed).toMatchObject({ partyId: env.partyId, message: MESSAGE });
    await expect(
      verifyEd25519Signature({
        message: new TextEncoder().encode(MESSAGE),
        signature: base64ToBytes(signed.signature),
        publicKey: decodeCantonPublicKey(env.key.publicKeyDer),
      }),
    ).resolves.toBe(true);
    // Every later status returns the same signature; nothing ran on the ledger.
    await expect(orgFor(env, "job").status(ticket)).resolves.toEqual(signed);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("signs a message of the full 8,192 bytes", async () => {
    const env = await setup({ appKeyMember: false, threshold: 1 });
    const message = `${MESSAGE}\n${"x".repeat(8_192 - MESSAGE.length - 1)}`;
    const ticket = await messageTicket(env, message);
    await expect(
      orgFor(env, ALICE).approve(ticket, jwt(ALICE)),
    ).resolves.toMatchObject({ state: "executed", kind: "message", message });
  });

  it.each([
    ["shorter than 64 bytes", "Acme owns this party."],
    ["a 32-byte hash as text", "a".repeat(32)],
    ["a control character", `${MESSAGE}\u0012`],
    ["a lone surrogate", `${MESSAGE}\ud800`],
    ["more than 8,192 bytes", "x".repeat(8_193)],
  ])("refuses a message %s before anyone is asked", async (_label, message) => {
    const env = await setup({ appKeyMember: false });
    await expect(
      orgFor(env, ALICE).propose({ kind: "message", message }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(env.authorizeActor).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  });

  it("asks the actor hook and the wallet's policy before Privy, and opens nothing when either refuses", async () => {
    const denied = await setup({
      appKeyMember: false,
      authorizeActor: (input) => input.kind !== "message",
    });
    await expect(messageTicket(denied)).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
    });
    expect(denied.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();

    const refused = await setup({
      appKeyMember: false,
      policy: () => ({
        id: "org",
        privyPolicyIds: ["policy-1"],
        authorize: async () => ({
          allow: false as const,
          reason: "No messages.",
        }),
      }),
    });
    await expect(messageTicket(refused)).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
    });
    expect(refused.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  });

  it("takes no relayed signature approval and builds no approval request for a message", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    await expect(
      orgFor(env, ALICE).approve(ticket, {
        userId: ALICE,
        signature: "c2lnbmF0dXJl",
        timestamp: NOW,
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    await expect(
      orgFor(env, ALICE).approvalRequest(ticket),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("rejects at Privy, after which it can never be signed", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    await expect(orgFor(env, BOB).reject(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
    await expect(orgFor(env, ALICE).status(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
    await expect(
      orgFor(env, ALICE).approve(ticket, jwt(ALICE)),
    ).resolves.toMatchObject({ state: "rejected" });
  });

  it("refuses a ticket whose message is not the text the intent signs", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    const swapped = {
      ...ticket,
      message: MESSAGE.replace("Acme", "Evil"),
    } as CantonPrivyOrganizationTicket;
    await expect(
      orgFor(env, ALICE).approve(swapped, jwt(ALICE)),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("returns no signature the current signers did not approve", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    await orgFor(env, ALICE).approve(ticket, jwt(ALICE));
    await orgFor(env, BOB).approve(ticket, jwt(BOB));
    // The signers changed since: Alice left, so only Bob of the new signers approved.
    const next = { ...env.quorum, userIds: [BOB, CAROL, "did:privy:dave"] };
    env.privy.setQuorum(next);
    const status = await env.server
      .organization({
        wallet: { ...env.spec, keyQuorum: next },
        partyId: env.partyId,
        auth: { userId: "job" },
      })
      .status(ticket);
    expect(status).toEqual({ state: "failed", code: "STATE_CONFLICT" });
  });

  it("asks the actor hook before returning a signature, approving or rejecting, and calls Privy for none it denies", async () => {
    const env = await setup({ appKeyMember: false, threshold: 1 });
    const ticket = await messageTicket(env);
    const denyAction = (action: string) =>
      env.authorizeActor.mockImplementation(
        (input) => !("action" in input) || input.action !== action,
      );

    denyAction("approve");
    await expect(
      orgFor(env, ALICE).approve(ticket, jwt(ALICE)),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();

    denyAction("reject");
    await expect(orgFor(env, ALICE).reject(ticket)).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
    });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();

    // Signed at Privy, but a caller the hook denies `resume` never gets the signature.
    env.authorizeActor.mockImplementation(() => true);
    await expect(
      orgFor(env, ALICE).approve(ticket, jwt(ALICE)),
    ).resolves.toMatchObject({ state: "executed" });
    denyAction("resume");
    await expect(orgFor(env, "job").status(ticket)).rejects.toMatchObject({
      code: "MANAGED_POLICY_DENIED",
    });
  });

  it("returns no signature that does not verify against the wallet's key", async () => {
    const env = await setup({ appKeyMember: false, threshold: 1 });
    const ticket = await messageTicket(env);
    env.privy.setSigningKey(await createEd25519Key("other"));
    await expect(
      orgFor(env, ALICE).approve(ticket, jwt(ALICE)),
    ).rejects.toMatchObject({ code: "PRIVY_SIGNATURE_INVALID" });
  });

  it("refuses an approval Privy does not show as the named member's", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    const authorize =
      env.privy.adapter.authorizeIntent.getMockImplementation()!;
    // Privy counts Bob for the token bound to Alice.
    env.privy.adapter.authorizeIntent.mockImplementationOnce((request) =>
      authorize({ ...request, userJwt: JWTS[BOB] as string }),
    );
    await expect(
      orgFor(env, ALICE).approve(ticket, jwt(ALICE)),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
  });

  it("refuses a ticket naming another wallet or party", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    for (const forged of [
      { ...ticket, walletId: "other-wallet" },
      { ...ticket, partyId: "other::1220aa" },
    ]) {
      await expect(
        orgFor(env, ALICE).status(forged as CantonPrivyOrganizationTicket),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.getIntent).not.toHaveBeenCalled();
  });

  /** Privy keeps an intent pending a little past its expiry (the fake flips it at once). */
  function privyLeavesExpiredPending(env: OrganizationEnv) {
    const read = env.privy.adapter.getIntent.getMockImplementation()!;
    env.privy.adapter.getIntent.mockImplementation(async (request) => {
      const record = await read(request);
      return record.status === "expired"
        ? { ...record, status: "pending" }
        : record;
    });
  }

  it("rejects an expired, still pending intent at Privy before it answers expired, and then it cannot be signed", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    await orgFor(env, ALICE).approve(ticket, jwt(ALICE));
    privyLeavesExpiredPending(env);
    env.advance(72 * HOUR);
    await expect(orgFor(env, "job").status(ticket)).resolves.toEqual({
      state: "expired",
      code: "SIGNING_REQUEST_EXPIRED",
    });
    expect(env.privy.adapter.rejectIntent).toHaveBeenCalledTimes(1);
    await expect(
      orgFor(env, BOB).approve(ticket, jwt(BOB)),
    ).resolves.not.toMatchObject({ state: "executed" });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
  });

  it("keeps reading expired once the SDK has closed an expired intent by rejecting it", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    privyLeavesExpiredPending(env);
    env.advance(72 * HOUR);
    const expired = { state: "expired", code: "SIGNING_REQUEST_EXPIRED" };
    await expect(orgFor(env, "job").status(ticket)).resolves.toEqual(expired);
    // Privy now reports rejected; the next read is not USER_REJECTED.
    await expect(orgFor(env, "job").status(ticket)).resolves.toEqual(expired);
  });

  it("reads a member's rejection before expiry as rejected", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    await orgFor(env, BOB).reject(ticket);
    env.advance(HOUR);
    await expect(orgFor(env, ALICE).status(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
  });

  it("returns the signature when Privy signed before the expired intent could be closed", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    await orgFor(env, ALICE).approve(ticket, jwt(ALICE));
    await orgFor(env, BOB).approve(ticket, jwt(BOB));
    env.advance(72 * HOUR);
    // The read raced Privy's signing: it still showed the intent pending.
    const read = env.privy.adapter.getIntent.getMockImplementation()!;
    env.privy.adapter.getIntent.mockImplementationOnce(async (request) => ({
      ...(await read(request)),
      status: "pending",
    }));
    await expect(orgFor(env, "job").status(ticket)).resolves.toMatchObject({
      state: "executed",
      kind: "message",
      message: MESSAGE,
    });
  });

  it("keeps a processing intent pending past its expiry, since Privy may still sign it", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await messageTicket(env);
    env.privy.intents.get(ticket.intentId)!.status = "processing";
    env.advance(72 * HOUR);
    await expect(orgFor(env, "job").status(ticket)).resolves.toMatchObject({
      state: "pending",
    });
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  });

  it("needs the spec's partyId", async () => {
    const env = await setup({ appKeyMember: false });
    await expect(
      env.server
        .organization({ wallet: env.spec, auth: { userId: ALICE } })
        .propose({ kind: "message", message: MESSAGE }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });
});

describe("cantonPrivyOrganizationTokenActions' wallet policy: messages", () => {
  it("allows any message for the organization's own party, and none for another", async () => {
    const policy = cantonPrivyOrganizationTokenActions({
      "transfer.accept": true,
    }).walletPolicy({
      id: "org",
      privyPolicyIds: ["policy-1"],
      partyHint: "acme",
      partyId: "acme::1220aa",
    });
    const ask = (partyId: string) =>
      policy.authorize(
        { kind: "message", partyId, message: MESSAGE },
        { signal: new AbortController().signal },
      );
    await expect(ask("acme::1220aa")).resolves.toMatchObject({ allow: true });
    await expect(ask("other::1220aa")).resolves.toMatchObject({
      allow: false,
    });
  });
});
