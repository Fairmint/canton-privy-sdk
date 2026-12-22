/** The policy's evaluation order and the decision trace `onError` receives when a step refuses. */
import { describe, expect, it, vi } from "vitest";

import {
  CantonPrivyError,
  PROTOCOL_VERSION,
  type CantonPrivyPreparedOperation,
  type CantonPrivyRpcRequest,
  type Cip103Account,
} from "../../../../src/index.js";
import {
  createCantonPrivyFetchTransport,
  onboardCantonPrivyParty,
} from "../../../../src/browser.js";
import {
  CantonPrivyPartyRefusedError,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCommandPolicy,
  type CantonPrivyPolicy,
  type CantonPrivyPolicyDecision,
  type CantonPrivyReplayStore,
  type CantonPrivyServerErrorEvent,
} from "../../../../src/server.js";
import { bytesToBase64 } from "../../../../src/core/encoding.js";
import { RPC_PROTOCOL } from "../../../../src/core/wire.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  createEd25519Key,
  fromHex,
  createTestLedger,
  createTestPartyLedger,
  privyCantonWallet,
  signRawHashWith,
  type TestKey,
} from "../../../support/index.js";

const URL_ = "https://app.example/api/canton";
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
/** A value a hook's error carries: it must never reach a decision. */
const LEAK = "hook-secret-1d2e";

interface Caller {
  readonly subject: string;
}

function accountOf(key: TestKey): Cip103Account {
  return { partyId: key.partyId, publicKeyDer: key.publicKeyDer };
}

function envelope(op: string, account: Cip103Account, params: unknown) {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account,
    params,
  } as const;
}

function prepareParams(organization: boolean) {
  return {
    commandId: "cmd-trace-1",
    commands: [
      {
        ExerciseCommand: {
          templateId: MINT_OFFER,
          contractId:
            "00d100000000000000000000000000000000000000000000000000000000000000",
          choice: "MintOffer_Accept",
          choiceArgument: {
            extraArgs: { context: { values: {} }, meta: { values: {} } },
          },
        },
      },
    ],
    ...(organization ? { organization: {} } : {}),
  };
}

const allowed = (step: CantonPrivyPolicyDecision["step"]) => ({
  step,
  allowed: true,
});

/**
 * A server whose every policy step records its name in `steps` and answers what `answers` says (allow by default). The
 * organization option is on, so `organization.actor` is asked for operations marked organization.
 */
async function setup(
  answers: {
    readonly writes?: () => unknown;
    readonly account?: (claimed: Cip103Account) => unknown;
    readonly actor?: () => unknown;
    readonly allow?: () => unknown;
    readonly allocate?: NonNullable<
      CantonPrivyPolicy<Caller>["party"]
    >["allocate"];
    readonly commands?: () => unknown;
    /** Runs before `organization.keyQuorum` answers. */
    readonly keyQuorum?: () => void;
    readonly replayStore?: CantonPrivyReplayStore;
  } = {},
) {
  const key = await createEd25519Key();
  const steps: string[] = [];
  const events: CantonPrivyServerErrorEvent[] = [];
  const ledger = createTestLedger();
  const partyLedger = createTestPartyLedger();
  const commands: CantonPrivyCommandPolicy<Caller> = {
    check: async () => {
      steps.push("commands");
      return (answers.commands ?? (() => ({ allow: true })))() as never;
    },
  };
  const policy: CantonPrivyPolicy<Caller> = {
    writes: async () => {
      steps.push("writes");
      return (answers.writes ?? (() => true))() as boolean;
    },
    account: async (_caller, claimed) => {
      steps.push("account");
      return (answers.account ?? ((value: Cip103Account) => value))(
        claimed,
      ) as Cip103Account | null;
    },
    commands,
    party: {
      allow: async () => {
        steps.push("party.allow");
        return (answers.allow ?? (() => true))() as boolean;
      },
      ...(answers.allocate !== undefined
        ? {
            allocate: async (input) => {
              steps.push("party.allocate");
              await answers.allocate?.(input);
            },
          }
        : {}),
    },
    organization: {
      actor: async () => {
        steps.push("organization.actor");
        return (answers.actor ?? (() => true))() as boolean;
      },
    },
  };
  const server = await createCantonPrivyServer<Caller>({
    audience: AUDIENCE,
    networkId: "canton:devnet",
    secret: SECRET,
    synchronizerId: SYNCHRONIZER,
    replayStore: answers.replayStore ?? createInMemoryCantonPrivyReplayStore(),
    ledger,
    parties: partyLedger,
    authenticate: async () => ({ subject: "user-1" }),
    policy,
    organization: {
      keyQuorum: () => {
        answers.keyQuorum?.();
        return {
          keyQuorumId: "kq-trace",
          threshold: 1,
          userIds: ["did:privy:alice"],
          authorizationPublicKeysDer: [],
        };
      },
    },
    onError: (event) => events.push(event),
  });
  const handle = (body: unknown) =>
    server.handle(
      new Request(URL_, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer user-1",
        },
        body: JSON.stringify(body),
      }),
    );
  return { key, steps, events, ledger, partyLedger, server, handle };
}

/** Everything a decision must never carry, for this key and request. */
function assertNoValues(
  decisions: readonly CantonPrivyPolicyDecision[] | undefined,
  key: TestKey,
) {
  const text = JSON.stringify(decisions);
  for (const value of [
    key.partyId,
    key.publicKeyDer,
    key.fingerprint,
    SECRET,
    LEAK,
    "user-1",
    "cmd-trace-1",
    "req-trace-1",
    "00d100000000000000000000000000000000000000000000000000000000000000",
    MINT_OFFER,
  ]) {
    expect(text).not.toContain(value);
  }
  for (const decision of decisions ?? []) {
    expect(Object.keys(decision).sort()).toEqual(
      expect.arrayContaining(["allowed", "step"]),
    );
    for (const field of Object.keys(decision)) {
      expect(["step", "allowed", "code", "reason"]).toContain(field);
    }
    expect(Object.isFrozen(decision)).toBe(true);
  }
}

describe("policy evaluation order", () => {
  it("asks writes, account, organization.actor, then commands for an organization's prepare, and traces the refusal", async () => {
    const { key, steps, events, ledger, handle } = await setup({
      account: (claimed) => ({ ...claimed, organization: true }),
      commands: () => ({
        allow: false,
        code: "POLICY_DENIED",
        reason: "This choice is not offered.",
      }),
    });
    const response = await handle(
      envelope("prepare", accountOf(key), prepareParams(true)),
    );
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: {
        code: -32000,
        data: { submitted: false, reason: "This choice is not offered." },
      },
    });
    expect(steps).toEqual([
      "writes",
      "account",
      "organization.actor",
      "commands",
    ]);
    expect(events).toHaveLength(1);
    expect(events[0]?.decisions).toEqual([
      allowed("writes"),
      allowed("account"),
      allowed("organization.actor"),
      {
        step: "commands",
        allowed: false,
        code: "POLICY_DENIED",
        reason: "This choice is not offered.",
      },
    ]);
    expect(Object.isFrozen(events[0]?.decisions)).toBe(true);
    assertNoValues(events[0]?.decisions, key);
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("asks writes, account, organization.actor, then party.allow for an organization's party proposal", async () => {
    const { key, steps, events, partyLedger, handle } = await setup({
      allow: () => {
        throw new CantonPrivyPartyRefusedError(`Refused ${LEAK}.`, {
          reason: "That name is taken.",
        });
      },
    });
    const response = await handle(
      envelope("prepareParty", accountOf(key), {
        requestId: "req-trace-1",
        partyHint: "alice",
        organization: {},
      }),
    );
    await expect(response.json()).resolves.toMatchObject({
      error: { code: -32000, data: { submitted: false } },
    });
    expect(steps).toEqual([
      "writes",
      "account",
      "organization.actor",
      "party.allow",
    ]);
    expect(events[0]?.decisions).toEqual([
      allowed("writes"),
      allowed("account"),
      allowed("organization.actor"),
      {
        step: "party.allow",
        allowed: false,
        code: "DENIED",
        reason: "That name is taken.",
      },
    ]);
    assertNoValues(events[0]?.decisions, key);
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
  });

  it("a personal prepare skips organization.actor: writes, account, commands", async () => {
    const { key, steps, events, handle } = await setup({
      commands: () => {
        throw new Error(`policy down ${LEAK}`);
      },
    });
    const response = await handle(
      envelope("prepare", accountOf(key), prepareParams(false)),
    );
    await expect(response.json()).resolves.toMatchObject({
      error: { code: -32603, data: { submitted: false } },
    });
    expect(steps).toEqual(["writes", "account", "commands"]);
    expect(events[0]?.decisions).toEqual([
      allowed("writes"),
      allowed("account"),
      { step: "commands", allowed: false, code: "THREW" },
    ]);
    // The hook's error stays the event's cause, for the server's logs only.
    expect(String(events[0]?.cause)).toContain(LEAK);
    assertNoValues(events[0]?.decisions, key);
  });

  it.each([
    {
      name: "writes answers false",
      answers: { writes: () => false },
      code: -32000,
      trace: [{ step: "writes", allowed: false, code: "DENIED" }],
    },
    {
      name: "writes throws",
      answers: {
        writes: () => {
          throw new Error(LEAK);
        },
      },
      code: -32603,
      trace: [{ step: "writes", allowed: false, code: "THREW" }],
    },
    {
      name: "account answers null",
      answers: { account: () => null },
      code: 4100,
      trace: [
        allowed("writes"),
        { step: "account", allowed: false, code: "DENIED" },
      ],
    },
    {
      name: "account throws",
      answers: {
        account: () => {
          throw new Error(LEAK);
        },
      },
      code: 4100,
      trace: [
        allowed("writes"),
        { step: "account", allowed: false, code: "THREW" },
      ],
    },
    {
      name: "organization.actor answers a truthy non-true value",
      answers: { actor: () => "yes" },
      code: 4100,
      trace: [
        allowed("writes"),
        allowed("account"),
        { step: "organization.actor", allowed: false, code: "DENIED" },
      ],
    },
    {
      name: "organization.actor throws",
      answers: {
        actor: () => {
          throw new Error(LEAK);
        },
      },
      code: 4100,
      trace: [
        allowed("writes"),
        allowed("account"),
        { step: "organization.actor", allowed: false, code: "THREW" },
      ],
    },
    {
      name: "commands answers { allow: 'true' }",
      answers: { commands: () => ({ allow: "true" }) },
      code: -32000,
      trace: [
        allowed("writes"),
        allowed("account"),
        allowed("organization.actor"),
        { step: "commands", allowed: false, code: "DENIED" },
      ],
    },
    {
      name: "commands replaces the disclosed contracts with an invalid list",
      answers: {
        commands: () => ({ allow: true, replaceDisclosedContracts: [7] }),
      },
      code: -32603,
      trace: [
        allowed("writes"),
        allowed("account"),
        allowed("organization.actor"),
        { step: "commands", allowed: false, code: "INVALID" },
      ],
    },
  ])(
    "the first refusal ends the request ($name): no later step, nothing prepared, the trace to onError",
    async ({ answers, code, trace }) => {
      const { key, steps, events, ledger, handle } = await setup(answers);
      const response = await handle(
        envelope("prepare", accountOf(key), prepareParams(true)),
      );
      const body = (await response.json()) as {
        error: { code: number; data: { submitted: boolean } };
      };
      expect(body.error.code).toBe(code);
      expect(body.error.data.submitted).toBe(false);
      expect(steps).toEqual(trace.map((decision) => decision.step));
      expect(events).toHaveLength(1);
      expect(events[0]?.decisions).toEqual(trace);
      assertNoValues(events[0]?.decisions, key);
      expect(ledger.prepareSubmission).not.toHaveBeenCalled();
    },
  );

  it("call() traces the same steps, writes included", async () => {
    const { key, events, server } = await setup({ account: () => null });
    const answer = await server.call(
      envelope(
        "prepare",
        accountOf(key),
        prepareParams(false),
      ) as CantonPrivyRpcRequest,
      { subject: "user-1" },
    );
    expect(answer.status).toBe(401);
    expect(events[0]?.decisions).toEqual([
      allowed("writes"),
      { step: "account", allowed: false, code: "DENIED" },
    ]);
  });

  it("a read asks account only, and a refusal no policy step made carries no decisions", async () => {
    const failing = await setup();
    failing.ledger.prepareSubmission.mockRejectedValueOnce(
      new Error("participant down"),
    );
    await failing.handle(
      envelope("prepare", accountOf(failing.key), prepareParams(false)),
    );
    expect(failing.steps).toEqual(["writes", "account", "commands"]);
    expect(failing.events).toHaveLength(1);
    expect(failing.events[0]).not.toHaveProperty("decisions");

    const marked = await setup({
      account: (claimed) => ({ ...claimed, organization: true }),
    });
    // The organization marker: an organization's account must mark its prepare, refused before the actor is asked.
    const response = await marked.handle(
      envelope("prepare", accountOf(marked.key), prepareParams(false)),
    );
    await expect(response.json()).resolves.toMatchObject({
      error: { code: -32602, data: { submitted: false } },
    });
    expect(marked.steps).toEqual(["writes", "account"]);
    expect(marked.events[0]).not.toHaveProperty("decisions");

    const reader = await setup({ account: () => null });
    await reader.handle(
      envelope("ledgerApi", accountOf(reader.key), {
        requestMethod: "get",
        resource: "/v2/state/ledger-end",
      }),
    );
    expect(reader.steps).toEqual(["account"]);
    expect(reader.events[0]?.decisions).toEqual([
      { step: "account", allowed: false, code: "DENIED" },
    ]);
  });

  it("traces party.allocate: writes, account, party.allocate at allocateParty", async () => {
    const refused = await setup({
      allocate: () => {
        throw new CantonPrivyPartyRefusedError(LEAK, {
          reason: "Ask an admin.",
        });
      },
    });
    const wallet = {
      kind: "user" as const,
      privyWallet: privyCantonWallet(refused.key),
      signRawHash: signRawHashWith(refused.key),
      appConfirm: async () => true,
    };
    const transport = (server: typeof refused.server) =>
      createCantonPrivyFetchTransport({
        url: URL_,
        fetch: async (url, init) =>
          server.handle(new Request(url, init), {
            caller: { subject: "user-1" },
          }),
      });
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        transport: transport(refused.server),
        partyHint: "alice",
      }),
    ).rejects.toThrow();
    // prepareParty passed (writes, account, party.allow); allocateParty asked writes, account, party.allocate.
    expect(refused.steps.slice(-3)).toEqual([
      "writes",
      "account",
      "party.allocate",
    ]);
    const event = refused.events.at(-1);
    expect(event?.op).toBe("allocateParty");
    expect(event?.decisions).toEqual([
      allowed("writes"),
      allowed("account"),
      {
        step: "party.allocate",
        allowed: false,
        code: "DENIED",
        reason: "Ask an admin.",
      },
    ]);
    assertNoValues(event?.decisions, refused.key);
    expect(refused.partyLedger.allocate).not.toHaveBeenCalled();

    const idle = await setup({ allocate: vi.fn(async () => undefined) });
    await expect(
      onboardCantonPrivyParty({
        wallet: {
          ...wallet,
          privyWallet: privyCantonWallet(idle.key),
          signRawHash: signRawHashWith(idle.key),
        },
        audience: AUDIENCE,
        transport: transport(idle.server),
        partyHint: "alice",
      }),
    ).rejects.toThrow();
    expect(idle.events.at(-1)?.decisions?.at(-1)).toEqual({
      step: "party.allocate",
      allowed: false,
      code: "INVALID",
    });
  });
});

describe("a policy hook that could not ask Privy", () => {
  const unavailable = () =>
    new CantonPrivyError("PRIVY_UNAVAILABLE", "identity", `down ${LEAK}`);
  const limited = () =>
    new CantonPrivyError("PRIVY_RATE_LIMITED", "identity", `busy ${LEAK}`, {
      retryAfterMs: 2_500,
    });
  const throwing = (error: () => Error) => () => {
    throw error();
  };

  /** A signed submission of a personal operation, or of the party's topology. */
  async function signed(
    s: Awaited<ReturnType<typeof setup>>,
    op: "prepare" | "prepareParty",
    params: unknown,
  ) {
    const response = await s.handle(envelope(op, accountOf(s.key), params));
    const { result } = (await response.json()) as {
      result: CantonPrivyPreparedOperation;
    };
    return {
      operationId: result.operationId,
      requestId: result.requestId,
      bindingToken: result.bindingToken,
      publicKeyDer: s.key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await s.key.sign(fromHex(result.payloadHex)),
      ),
    };
  }

  const partyParams = { requestId: "req-1", partyHint: "alice" };
  for (const { step, answers, op, params } of [
    {
      step: "writes",
      answers: (error: () => Error) => ({ writes: throwing(error) }),
      op: "prepare",
      params: prepareParams(false),
    },
    {
      step: "account",
      answers: (error: () => Error) => ({ account: throwing(error) }),
      op: "prepare",
      params: prepareParams(false),
    },
    {
      step: "account",
      answers: (error: () => Error) => ({ account: throwing(error) }),
      op: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
    },
    {
      step: "organization.actor",
      answers: (error: () => Error) => ({ actor: throwing(error) }),
      op: "prepare",
      params: prepareParams(true),
    },
    {
      step: "commands",
      answers: (error: () => Error) => ({ commands: throwing(error) }),
      op: "prepare",
      params: prepareParams(false),
    },
    {
      step: "party.allow",
      answers: (error: () => Error) => ({ allow: throwing(error) }),
      op: "prepareParty",
      params: partyParams,
    },
  ] as const) {
    it(`answers 503, never a refusal of the caller: ${step} at ${op}`, async () => {
      for (const { error, code, category, message, headers, delay } of [
        {
          error: unavailable,
          code: -32603,
          category: "unavailable",
          message: "Privy is unavailable; try again.",
          headers: null,
          delay: {},
        },
        {
          error: limited,
          code: -32005,
          category: "rate-limited",
          message: "Privy rate-limited the request; try again later.",
          headers: "3",
          delay: { retryAfterMs: 2_500 },
        },
      ]) {
        const { key, events, handle, ledger } = await setup(answers(error));
        const response = await handle(envelope(op, accountOf(key), params));
        expect(response.status).toBe(503);
        expect(response.headers.get("retry-after")).toBe(headers);
        await expect(response.json()).resolves.toEqual({
          error: {
            code,
            message,
            data: {
              category,
              backendCode: error().code,
              ...delay,
              submitted: false,
            },
          },
        });
        expect(events).toHaveLength(1);
        expect(events[0]).toMatchObject({
          status: 503,
          code,
          category,
          backendCode: error().code,
        });
        expect(String(events[0]?.cause)).toContain(LEAK);
        expect(events[0]?.decisions?.at(-1)).toEqual({
          step,
          allowed: false,
          code: "THREW",
        });
        expect(ledger.prepareSubmission).not.toHaveBeenCalled();
      }
    });
  }

  it("answers 503 before allocate(), and outcome unknown after it", async () => {
    let after = false;
    const s = await setup({
      allocate: async ({ allocate }) => {
        if (after) await allocate();
        throw unavailable();
      },
    });
    const submission = await signed(s, "prepareParty", partyParams);
    const allocateBody = envelope(
      "allocateParty",
      accountOf(s.key),
      submission,
    );
    const before = await s.handle(allocateBody);
    expect(before.status).toBe(503);
    await expect(before.json()).resolves.toMatchObject({
      error: { code: -32603, data: { submitted: false } },
    });
    expect(s.partyLedger.allocate).not.toHaveBeenCalled();
    after = true;
    const lost = await s.handle(allocateBody);
    expect(lost.status).toBe(500);
    const body = (await lost.json()) as { error: { data?: object } };
    expect(body).toMatchObject({ error: { code: -32002 } });
    expect(body.error.data).not.toHaveProperty("submitted");
  });

  it("at execute, answers 503 only once a shared store's claim closed the operation", async () => {
    for (const shared of [true, false]) {
      let down = false;
      const memory = createInMemoryCantonPrivyReplayStore();
      const s = await setup({
        commands: () => {
          if (down) throw limited();
          return { allow: true };
        },
        ...(shared
          ? { replayStore: { ...memory, shared: true as const } }
          : {}),
      });
      const submission = await signed(s, "prepare", prepareParams(false));
      const executeBody = envelope("execute", accountOf(s.key), submission);
      down = true;
      const response = await s.handle(executeBody);
      const body = (await response.json()) as {
        error: { message: string; data: Record<string, unknown> };
      };
      if (shared) {
        expect(response.status).toBe(503);
        expect(body).toMatchObject({
          error: {
            code: -32005,
            message:
              "Privy could not be asked; nothing was submitted. Prepare the operation again.",
            data: { category: "rate-limited", submitted: false },
          },
        });
      } else {
        // Another instance may have executed it: nothing here may read as "try again".
        expect(response.status).toBe(500);
        expect(response.headers.get("retry-after")).toBeNull();
        expect(body).toEqual({
          error: {
            code: -32002,
            message:
              "The transaction outcome is unknown; do not automatically resubmit.",
            data: { commandId: "cmd-trace-1" },
          },
        });
      }
      expect(String(s.events.at(-1)?.cause)).toContain(LEAK);
      // Claimed either way: the same submission never runs later.
      down = false;
      await expect(
        s.handle(executeBody).then((again) => again.json()),
      ).resolves.toMatchObject({ error: { code: -32002 } });
      expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    }
  });

  it("leaves an organization's operation unclaimed when Privy is down at execute, so the same one runs later", async () => {
    for (const step of ["actor", "commands"] as const) {
      let down = false;
      const s = await setup({
        account: (claimed) => ({ ...claimed, organization: true }),
        [step]: () => {
          if (down) throw unavailable();
          return step === "actor" ? true : { allow: true };
        },
      });
      const executeBody = envelope("execute", accountOf(s.key), {
        ...(await signed(s, "prepare", prepareParams(true))),
        organization: true,
      });
      down = true;
      const response = await s.handle(executeBody);
      expect(response.status).toBe(503);
      // Still live: it says to try again, never to prepare another one beside it.
      await expect(response.json()).resolves.toMatchObject({
        error: {
          code: -32603,
          message: "Privy is unavailable; try again.",
          data: { submitted: false },
        },
      });
      expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
      down = false;
      expect((await s.handle(executeBody)).status).toBe(200);
      expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    }
  });

  it("answers 503 when organization.keyQuorum could not ask Privy, at prepare and prepareParty", async () => {
    for (const [op, params] of [
      ["prepare", prepareParams(true)],
      ["prepareParty", { ...partyParams, organization: {} }],
    ] as const) {
      const s = await setup({
        account: (claimed) => ({ ...claimed, organization: true }),
        keyQuorum: throwing(limited),
      });
      const response = await s.handle(envelope(op, accountOf(s.key), params));
      expect(response.status, op).toBe(503);
      expect(response.headers.get("retry-after")).toBe("3");
      await expect(response.json()).resolves.toEqual({
        error: {
          code: -32005,
          message: "Privy rate-limited the request; try again later.",
          data: {
            category: "rate-limited",
            backendCode: "PRIVY_RATE_LIMITED",
            retryAfterMs: 2_500,
            submitted: false,
          },
        },
      });
      expect(String(s.events.at(-1)?.cause)).toContain(LEAK);
      expect(s.ledger.prepareSubmission).not.toHaveBeenCalled();
    }
    // Any other throw stays the hook's failure.
    const s = await setup({
      account: (claimed) => ({ ...claimed, organization: true }),
      keyQuorum: throwing(() => new Error("database down")),
    });
    const failed = await s.handle(
      envelope("prepare", accountOf(s.key), prepareParams(true)),
    );
    expect(failed.status).toBe(500);
    await expect(failed.json()).resolves.toEqual({
      error: {
        code: -32603,
        message: "The organization's signers could not be read.",
        data: { submitted: false },
      },
    });
  });

  it("claims nothing when organization.keyQuorum could not ask Privy at execute, so the same operation runs later", async () => {
    let down = false;
    const replayStore = createInMemoryCantonPrivyReplayStore();
    const claim = vi.spyOn(replayStore, "claim");
    const s = await setup({
      account: (claimed) => ({ ...claimed, organization: true }),
      keyQuorum: () => {
        if (down) throw unavailable();
      },
      replayStore,
    });
    const executeBody = envelope("execute", accountOf(s.key), {
      ...(await signed(s, "prepare", prepareParams(true))),
      organization: true,
    });
    down = true;
    const response = await s.handle(executeBody);
    expect(response.status).toBe(503);
    await expect(response.json()).resolves.toMatchObject({
      error: {
        code: -32603,
        message: "Privy is unavailable; try again.",
        data: { backendCode: "PRIVY_UNAVAILABLE", submitted: false },
      },
    });
    expect(claim).not.toHaveBeenCalled();
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    down = false;
    expect((await s.handle(executeBody)).status).toBe(200);
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("answers a replay as outcome unknown, not 503, when an organization's hook could not ask Privy", async () => {
    for (const hook of ["keyQuorum", "actor", "commands"] as const) {
      let down = false;
      const s = await setup({
        account: (claimed) => ({ ...claimed, organization: true }),
        [hook]: () => {
          if (down) throw unavailable();
          return hook === "commands" ? { allow: true } : true;
        },
      });
      const executeBody = envelope("execute", accountOf(s.key), {
        ...(await signed(s, "prepare", prepareParams(true))),
        organization: true,
      });
      expect((await s.handle(executeBody)).status, hook).toBe(200);
      down = true;
      const replayed = (await (await s.handle(executeBody)).json()) as {
        error: { code: number; data: object };
      };
      expect(replayed.error.code, hook).toBe(-32002);
      expect(replayed.error.data).toEqual({ commandId: "cmd-trace-1" });
      expect(String(s.events.at(-1)?.cause)).toContain(LEAK);
      expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    }
  });

  it("answers a replay as outcome unknown when an organization's hook now refuses it", async () => {
    for (const hook of ["actor", "commands", "keyQuorum"] as const) {
      let refuses = false;
      const s = await setup({
        account: (claimed) => ({ ...claimed, organization: true }),
        [hook]: () => {
          if (refuses && hook === "keyQuorum") throw new Error("no signers");
          return hook === "commands" ? { allow: !refuses } : !refuses;
        },
      });
      const executeBody = async (commandId: string) =>
        envelope("execute", accountOf(s.key), {
          ...(await signed(s, "prepare", {
            ...prepareParams(true),
            commandId,
          })),
          organization: true,
        });
      const executed = await executeBody("cmd-executed");
      const pending = await executeBody("cmd-pending");
      expect((await s.handle(executed)).status, hook).toBe(200);
      refuses = true;
      const answer = async (body: Awaited<ReturnType<typeof executeBody>>) =>
        (
          (await (await s.handle(body)).json()) as {
            error: { code: number; data: object };
          }
        ).error;
      expect(await answer(executed), hook).toMatchObject({
        code: -32002,
        data: { commandId: "cmd-executed" },
      });
      expect((await answer(executed)).data).not.toHaveProperty("submitted");
      // One that never ran keeps its refusal, unclaimed: an allowed caller may still execute it.
      expect((await answer(pending)).data, hook).toMatchObject({
        submitted: false,
      });
      refuses = false;
      expect((await s.handle(pending)).status, hook).toBe(200);
      expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(2);
    }
  });

  it("answers 503 with submitted: false when policy.account fails at execute, and claims nothing", async () => {
    let down = false;
    const s = await setup({
      account: (claimed) => {
        if (down) throw unavailable();
        return claimed;
      },
    });
    const executeBody = envelope(
      "execute",
      accountOf(s.key),
      await signed(s, "prepare", prepareParams(false)),
    );
    down = true;
    const response = await s.handle(executeBody);
    expect(response.status).toBe(503);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: -32603, data: { submitted: false } },
    });
    down = false;
    expect((await s.handle(executeBody)).status).toBe(200);
  });

  it("answers 503 in process too, without HTTP headers", async () => {
    const s = await setup({ account: throwing(limited) });
    await expect(
      s.server.call(
        envelope(
          "prepare",
          accountOf(s.key),
          prepareParams(false),
        ) as CantonPrivyRpcRequest,
        { subject: "user-1" },
      ),
    ).resolves.toMatchObject({
      status: 503,
      body: { error: { data: { retryAfterMs: 2_500 } } },
    });
  });
});
