/**
 * The organization-approvals example's member page end to end (`verifyProposal`): a real party proposal from the
 * organization backend, its intent read from a fake Privy with the member's token, the ticket verified against that
 * intent by the SDK's `verifyCantonPrivyOrganizationTicket`, then the server's approval request checked against both.
 */
import { formatRequestForAuthorizationSignature } from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import { proposeCantonPrivyOrganizationParty } from "../../../src/server/organization/party.js";
import { ALICE, HOUR, setup } from "../../support/privy-organization.js";
import { TEST_PARTICIPANT_UID } from "../../support/topology.js";

// The page imports the published entry point; vitest.config.ts resolves it to this checkout's source.

const { loadProposal, verifyProposal } =
  await import("../../../examples/organization-approvals/browser/verify.js");

const APP_ID = "app-test";
const WINDOW_MS = 5 * 60 * 1000;

async function proposal() {
  const env = await setup({ appKeyMember: false });
  const status = await proposeCantonPrivyOrganizationParty({
    ...env.partyBase(ALICE),
    partyHint: "acme",
    ttlMs: 2 * 24 * HOUR,
  });
  if (status.status !== "pending") throw new Error("not pending");
  const ticket = JSON.parse(JSON.stringify(status.ticket)) as {
    readonly intentId: string;
  };
  const stored = env.privy.intents.get(ticket.intentId);
  if (!stored) throw new Error("no intent");
  const url = `https://api.privy.io/v1/wallets/${stored.walletId}/raw_sign`;
  const body = { params: { hash: stored.hashHex, encoding: "hex" } };
  /** What Privy answers the member's token for `GET /v1/intents/<id>`. */
  const privyIntent = {
    intent_id: stored.intentId,
    intent_type: "RAW_SIGN",
    resource_id: stored.walletId,
    status: "pending",
    custom_expiry: true,
    expires_at: stored.expiresAtMs,
    request_details: { method: "POST", url, body },
  };
  /** The approval request a correct server relays: Privy's input, Privy's bytes, Privy's deadline. */
  const approvalRequest = (
    overrides: {
      readonly payloadBase64?: string;
      readonly signBeforeMs?: number;
      readonly body?: unknown;
    } = {},
  ) => {
    const timestamp = env.now();
    const input = {
      version: 1 as const,
      method: "POST" as const,
      url,
      body: overrides.body ?? body,
      timestamp,
      intent_id: stored.intentId,
      headers: {
        "privy-app-id": APP_ID,
        "privy-request-expiry": String(stored.expiresAtMs),
      },
    };
    return {
      intentId: stored.intentId,
      input,
      payloadBase64:
        overrides.payloadBase64 ??
        Buffer.from(
          formatRequestForAuthorizationSignature(structuredClone(input)),
        ).toString("base64"),
      signBeforeMs: overrides.signBeforeMs ?? timestamp + WINDOW_MS,
    };
  };
  const fetchImpl = vi.fn(
    async (_url: string | URL | Request, _init?: RequestInit) =>
      new Response(JSON.stringify(privyIntent), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
  );
  const view = (request: unknown) => ({
    ticket: status.ticket,
    walletId: "org-wallet",
    partyId: env.partyId,
    approvalRequest: request,
  });
  const verify = (request: unknown) =>
    verifyProposal(view(request), {
      appId: APP_ID,
      accessToken: "member-token",
      organization: { walletId: "org-wallet", partyId: env.partyId },
      participantUid: TEST_PARTICIPANT_UID,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      now: env.now,
    });
  return { env, stored, approvalRequest, fetchImpl, verify };
}

describe("verifyProposal (organization-approvals example)", () => {
  it("loadProposal without fetchImpl calls the global fetch as globalThis.fetch, looked up at call time", async () => {
    const receivers: unknown[] = [];
    const urls: string[] = [];
    vi.stubGlobal("fetch", function (this: unknown, input: string) {
      receivers.push(this);
      urls.push(input);
      if (this !== globalThis) throw new TypeError("Illegal invocation");
      return Promise.resolve(
        new Response(JSON.stringify({ id: "p 1" }), {
          headers: { "content-type": "application/json" },
        }),
      );
    });
    try {
      await expect(
        loadProposal("https://org.example/api", "p 1", {
          authorization: "Bearer member-token",
        }),
      ).resolves.toEqual({ id: "p 1" });
      expect(urls).toEqual(["https://org.example/api/proposals/p%201/review"]);
      expect(receivers).toEqual([globalThis]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("reads the intent from Privy, verifies the ticket against it, and accepts that intent's request", async () => {
    const { stored, approvalRequest, fetchImpl, verify } = await proposal();
    const request = approvalRequest();
    const verified = await verify(request);
    expect(fetchImpl).toHaveBeenCalledWith(
      `https://api.privy.io/v1/intents/${stored.intentId}`,
      {
        headers: {
          "privy-app-id": APP_ID,
          authorization: "Bearer member-token",
        },
      },
    );
    expect(verified.check).toMatchObject({
      kind: "party",
      intentId: stored.intentId,
      multiHashHex: stored.hashHex.slice(2),
    });
    expect(verified.approvalRequest).toBe(request);
  });

  it("refuses a payload that is not the canonical bytes of the intent's input", async () => {
    const { approvalRequest, verify } = await proposal();
    const other = approvalRequest({
      body: { params: { hash: `0x${"ef".repeat(34)}`, encoding: "hex" } },
    });
    await expect(
      verify(approvalRequest({ payloadBase64: other.payloadBase64 })),
    ).rejects.toThrow(/payload is not the canonical bytes/u);
  });

  it("refuses a request whose signBeforeMs has passed", async () => {
    const { env, approvalRequest, verify } = await proposal();
    await expect(
      verify(approvalRequest({ signBeforeMs: env.now() - 1 })),
    ).rejects.toThrow(/expired/u);
  });

  it("refuses a request for another body than the intent read from Privy", async () => {
    const { approvalRequest, verify } = await proposal();
    await expect(
      verify(
        approvalRequest({
          body: { params: { hash: `0x${"ef".repeat(34)}`, encoding: "hex" } },
        }),
      ),
    ).rejects.toThrow(/not the request of the intent/u);
  });

  it("refuses a proposal the server presents for another wallet or party than the page is configured for, before Privy is read", async () => {
    const { env, approvalRequest, fetchImpl } = await proposal();
    const request = approvalRequest({});
    for (const claimed of [
      { walletId: "other-wallet", partyId: env.partyId },
      {
        walletId: "org-wallet",
        partyId: `other::${env.partyId.split("::")[1]}`,
      },
    ]) {
      fetchImpl.mockClear();
      await expect(
        verifyProposal(
          { ticket: {}, approvalRequest: request, ...claimed },
          {
            appId: APP_ID,
            accessToken: "member-token",
            organization: { walletId: "org-wallet", partyId: env.partyId },
            fetchImpl: fetchImpl as unknown as typeof fetch,
          },
        ),
      ).rejects.toThrow(/not for this organization/u);
      expect(fetchImpl).not.toHaveBeenCalled();
    }
  });
});
