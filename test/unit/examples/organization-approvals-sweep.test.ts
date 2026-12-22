/**
 * The organization-approvals example's cron (`sweep`): a proposal that throws is logged by its intent ID and error code,
 * and every other proposal, on its page and the next, is still resumed. The server module runs with a fake
 * organization, no port and no timer.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { CantonPrivyError } from "../../../src/index.js";

const listIntents = vi.fn();
const resumeByIntent = vi.fn();

vi.mock("node:http", () => ({
  createServer: () => ({ listen: () => undefined }),
}));
vi.mock("@fairmint/canton-privy-sdk/server", async (original) => ({
  ...(await original<typeof import("../../../src/server.js")>()),
  createCantonPrivyServer: async () => ({
    organization: () => ({ listIntents, resumeByIntent }),
  }),
}));

const ENV = {
  PRIVY_APP_ID: "app-test",
  PRIVY_APP_SECRET: "secret-test",
  PRIVY_WEBHOOK_SECRET: "unused",
  PRIVY_POLICY_ID: "policy-1",
  CANTON_BINDING_SECRET: "unused",
  LEDGER_API_URL: "http://localhost:1",
  LEDGER_API_TOKEN: "unused",
  LEDGER_USER_ID: "unused",
  ORGANIZATION: JSON.stringify({
    partyHint: "acme",
    partyId: "acme::1220aa",
    keyQuorum: {
      keyQuorumId: "kq-1",
      threshold: 1,
      userIds: ["did:privy:alice"],
      authorizationPublicKeysDer: [],
    },
  }),
};

beforeEach(async () => {
  const { generateP256KeyPair } = await import("@privy-io/node");
  const { privateKey } = await generateP256KeyPair();
  for (const [name, value] of Object.entries(ENV)) vi.stubEnv(name, value);
  vi.stubEnv("PRIVY_AUTHORIZATION_KEY", privateKey);
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("the organization-approvals example's sweep", () => {
  it("resumes every proposal, past one that throws", async () => {
    const { sweep } =
      await import("../../../examples/organization-approvals/server.js");
    const logged = vi.spyOn(console, "error").mockReturnValue(undefined);
    listIntents
      .mockResolvedValueOnce({
        intents: [{ intentId: "intent-3" }, { intentId: "intent-2" }],
        next: "w:1",
      })
      .mockResolvedValueOnce({ intents: [{ intentId: "intent-1" }] });
    resumeByIntent.mockImplementation(async ({ intentId }) => {
      if (intentId !== "intent-3") return { found: false };
      throw new CantonPrivyError("POLICY_DENIED", "policy", "Not declared.");
    });
    await sweep();
    expect(
      resumeByIntent.mock.calls.map(([{ intentId }]) => intentId as string),
    ).toEqual(["intent-3", "intent-2", "intent-1"]);
    expect(listIntents).toHaveBeenLastCalledWith({
      includeSuperseded: true,
      cursor: "w:1",
    });
    expect(logged.mock.calls).toEqual([["sweep: intent-3: POLICY_DENIED"]]);
  });
});
