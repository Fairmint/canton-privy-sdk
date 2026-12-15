/**
 * Every execute asks the command policy again (`operation: "execute"`), on the commands the binding token kept, before
 * the replay claim: an app's pause switched on after the user signed refuses the submission, and leaves it unspent.
 */
import { describe, expect, it, vi } from "vitest";

import { PROTOCOL_VERSION, type Cip103Command } from "../../../../src/index.js";
import {
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCommandCheckInput,
  type CantonPrivyCommandDecision,
  type CantonPrivyCommandPolicy,
  type CantonPrivyReplayStore,
  type CantonPrivyServerErrorEvent,
} from "../../../../src/server.js";
import { bytesToBase64 } from "../../../../src/core/encoding.js";
import { RPC_PROTOCOL } from "../../../../src/core/wire.js";
import { createCantonPrivyOperationIssuer } from "../../../../src/internal/issuer.js";
import { createCantonPrivyProvider as createManagedProvider } from "../../../../src/server/managed/provider.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  allowAllPolicy,
  buildPreparedTransaction,
  createAuthorizationKey,
  createEd25519Key,
  createManagedAdapter,
  createTestBackend,
  fromHex,
  managedWallet,
  type TestKey,
} from "../../../support/index.js";

const V2 = "HASHING_SCHEME_VERSION_V2";
const V3 = "HASHING_SCHEME_VERSION_V3";

const MINT_OFFER_ACCEPT: Cip103Command = {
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
};

/** An app's own order choice, as a Tradecraft swap order is to the SDK: a template no default rule knows. */
const CREATE_ORDER: Cip103Command = {
  ExerciseCommand: {
    templateId: "#example-venue:Venue.Order:Factory",
    contractId:
      "00e200000000000000000000000000000000000000000000000000000000000000",
    choice: "Factory_CreateOrders",
    choiceArgument: { orders: [] },
  },
};

const NO_LONGER_ALLOWED = {
  code: -32000,
  message: "The command is no longer allowed.",
  data: { commandId: "cmd-1", category: "not-allowed", submitted: false },
};

function envelope(op: string, key: TestKey, params: unknown) {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
    params,
  };
}

/** A command policy behind an app's pause switch: it allows while `open`, and records every input. */
function pausablePolicy(
  deny: CantonPrivyCommandDecision = { allow: false },
): CantonPrivyCommandPolicy<unknown> & {
  open: boolean;
  readonly inputs: CantonPrivyCommandCheckInput<unknown>[];
} {
  const inputs: CantonPrivyCommandCheckInput<unknown>[] = [];
  const policy = {
    open: true,
    inputs,
    check: vi.fn(async (input: CantonPrivyCommandCheckInput<unknown>) => {
      inputs.push(input);
      return policy.open ? ({ allow: true } as const) : deny;
    }),
  };
  return policy;
}

/** A backend under `commands`, a user prepare of `params`, and the user's signed submission of what came back. */
async function preparedAndSigned(
  commands: CantonPrivyCommandPolicy<unknown>,
  options: {
    readonly params?: Record<string, unknown>;
    readonly hashingSchemeVersion?: typeof V2 | typeof V3;
    readonly replayStore?: CantonPrivyReplayStore;
  } = {},
) {
  const key = await createEd25519Key();
  const replayStore =
    options.replayStore ?? createInMemoryCantonPrivyReplayStore();
  const claim = vi.spyOn(replayStore, "claim");
  const errors: CantonPrivyServerErrorEvent[] = [];
  const { backend, ledger } = await createTestBackend({
    policy: { commands },
    replayStore,
    onError: (event) => errors.push(event),
    ...(options.hashingSchemeVersion !== undefined
      ? { hashingSchemeVersion: options.hashingSchemeVersion }
      : {}),
  });
  const prepared = await backend.handle(
    envelope("prepare", key, {
      commandId: "cmd-1",
      commands: [MINT_OFFER_ACCEPT],
      ...options.params,
    }),
    { type: "session" },
  );
  expect(prepared).toMatchObject({ status: 200 });
  const operation = (
    prepared.body as {
      result: {
        operationId: string;
        requestId: string;
        bindingToken: string;
        payloadHex: string;
      };
    }
  ).result;
  const submission = {
    operationId: operation.operationId,
    requestId: operation.requestId,
    bindingToken: operation.bindingToken,
    publicKeyDer: key.publicKeyDer,
    signatureBase64: bytesToBase64(
      await key.sign(fromHex(operation.payloadHex)),
    ),
  };
  const execute = () =>
    backend.handle(envelope("execute", key, submission), { type: "session" });
  return { key, backend, ledger, errors, claim, execute };
}

describe("execute asks the command policy again", () => {
  it.each([V2, V3] as const)(
    "refuses a signed submission once the policy denies (a pause), before the claim, and runs it once allowed again (%s)",
    async (hashingSchemeVersion) => {
      const policy = pausablePolicy();
      const setup = await preparedAndSigned(policy, { hashingSchemeVersion });
      policy.open = false;
      await expect(setup.execute()).resolves.toMatchObject({
        status: 400,
        body: { error: NO_LONGER_ALLOWED },
      });
      expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
      expect(setup.claim).not.toHaveBeenCalled();
      expect(setup.errors).toHaveLength(1);
      expect(setup.errors[0]).toMatchObject({ op: "execute", code: -32000 });
      expect(setup.errors[0]?.decisions).toContainEqual({
        step: "commands",
        allowed: false,
        code: "DENIED",
      });
      // Unspent: the same submission executes once the pause is lifted.
      policy.open = true;
      await expect(setup.execute()).resolves.toMatchObject({ status: 200 });
      expect(setup.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
      expect(policy.inputs.map((input) => input.operation)).toEqual([
        "prepare",
        "execute",
        "execute",
      ]);
    },
  );

  it("asks with operation execute and what prepare was asked: every command in order, disclosures, synchronizer and preference", async () => {
    const policy = pausablePolicy();
    const setup = await preparedAndSigned(policy, {
      params: {
        commands: [MINT_OFFER_ACCEPT, CREATE_ORDER],
        synchronizerId: SYNCHRONIZER,
        packageIdSelectionPreference: ["a".repeat(64)],
      },
    });
    await expect(setup.execute()).resolves.toMatchObject({ status: 200 });
    const [atPrepare, atExecute] = policy.inputs;
    expect(atPrepare?.operation).toBe("prepare");
    expect(atExecute).toMatchObject({
      operation: "execute",
      caller: { type: "session" },
      account: { partyId: setup.key.partyId, organization: false },
      commands: [MINT_OFFER_ACCEPT, CREATE_ORDER],
      disclosedContracts: [],
      synchronizerId: SYNCHRONIZER,
      packageIdSelectionPreference: ["a".repeat(64)],
    });
    // The same account as at prepare, and nothing but the operation differs.
    const { operation: _p, ledger: _lp, ...preparedRest } = atPrepare!;
    const { operation: _e, ledger: _le, ...executedRest } = atExecute!;
    expect(executedRest).toEqual(preparedRest);
    expect(Object.isFrozen(atExecute)).toBe(true);
  });

  it("refuses at execute a command a policy allows at prepare only, carrying the denial's code and reason", async () => {
    const policy: CantonPrivyCommandPolicy<unknown> = {
      check: async ({ operation }) =>
        operation === "execute"
          ? {
              allow: false,
              code: "POLICY_DENIED",
              reason: "Trading is paused.",
            }
          : { allow: true },
    };
    const setup = await preparedAndSigned(policy, {
      params: { commands: [CREATE_ORDER] },
    });
    await expect(setup.execute()).resolves.toMatchObject({
      status: 400,
      body: {
        error: {
          ...NO_LONGER_ALLOWED,
          data: {
            ...NO_LONGER_ALLOWED.data,
            backendCode: "POLICY_DENIED",
            reason: "Trading is paused.",
          },
        },
      },
    });
    expect(setup.errors[0]?.decisions).toContainEqual({
      step: "commands",
      allowed: false,
      code: "POLICY_DENIED",
      reason: "Trading is paused.",
    });
    expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(setup.claim).not.toHaveBeenCalled();
  });

  it("ignores a replacement list an allowing policy returns at execute, even an invalid one", async () => {
    let calls = 0;
    const setup = await preparedAndSigned({
      check: async () => {
        calls += 1;
        return calls === 1
          ? { allow: true }
          : ({ allow: true, replaceDisclosedContracts: [7] } as never);
      },
    });
    await expect(setup.execute()).resolves.toMatchObject({ status: 200 });
    expect(setup.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("answers a policy that throws at execute with -32603, nothing submitted or claimed", async () => {
    let calls = 0;
    const setup = await preparedAndSigned({
      check: async () => {
        calls += 1;
        if (calls > 1) throw new Error("flag store down");
        return { allow: true };
      },
    });
    await expect(setup.execute()).resolves.toMatchObject({
      status: 500,
      body: {
        error: {
          code: -32603,
          message: "The command policy failed.",
          data: { submitted: false },
        },
      },
    });
    expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(setup.claim).not.toHaveBeenCalled();
    expect((setup.errors[0]?.cause as Error).message).toBe("flag store down");
  });

  it("leaves a retry of an executed operation to the claim (-32002), never a not-submitted refusal", async () => {
    const policy = pausablePolicy();
    const setup = await preparedAndSigned(policy);
    await expect(setup.execute()).resolves.toMatchObject({ status: 200 });
    policy.open = false;
    const retried = await setup.execute();
    expect(retried).toMatchObject({ body: { error: { code: -32002 } } });
    expect(JSON.stringify(retried.body)).not.toContain('"submitted":false');
    expect(policy.inputs.map((input) => input.operation)).toEqual([
      "prepare",
      "execute",
    ]);
    expect(setup.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("leaves to the claim a retry whose policy denies while a concurrent execute claims the operation", async () => {
    let calls = 0;
    let secondAsked!: () => void;
    const secondAskedPromise = new Promise<void>((resolve) => {
      secondAsked = resolve;
    });
    let firstDone!: Promise<unknown>;
    const setup = await preparedAndSigned({
      check: async () => {
        calls += 1;
        if (calls === 1) return { allow: true }; // prepare
        if (calls === 2) {
          // The first execute is allowed once the second is already asking (it found the operation unclaimed).
          await secondAskedPromise;
          return { allow: true };
        }
        // The second execute: the pause lands, and it answers after the first has claimed and submitted.
        secondAsked();
        await firstDone;
        return { allow: false };
      },
    });
    firstDone = setup.execute();
    const second = setup.execute();
    await expect(firstDone).resolves.toMatchObject({ status: 200 });
    const retried = await second;
    expect(retried).toMatchObject({ body: { error: { code: -32002 } } });
    expect(JSON.stringify(retried.body)).not.toContain('"submitted":false');
    expect(setup.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["has no isClaimed", {}],
    [
      "fails to answer isClaimed",
      {
        isClaimed: async () => {
          throw new Error("store down");
        },
      },
    ],
  ] as const)(
    "lets the claim decide a refusal when the store %s: a first claim answers not submitted, and uses the operation up",
    async (_label, extra) => {
      const memory = createInMemoryCantonPrivyReplayStore();
      const replayStore: CantonPrivyReplayStore = {
        claim: (input) => memory.claim(input),
        ...extra,
      };
      const policy = pausablePolicy();
      const setup = await preparedAndSigned(policy, { replayStore });
      policy.open = false;
      await expect(setup.execute()).resolves.toMatchObject({
        status: 400,
        body: { error: NO_LONGER_ALLOWED },
      });
      expect(setup.claim).toHaveBeenCalledTimes(1);
      expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
      // Spent: once allowed again, the same submission is a replay (prepare it again).
      policy.open = true;
      await expect(setup.execute()).resolves.toMatchObject({
        body: { error: { code: -32002 } },
      });
      expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    },
  );

  it("answers -32002, never not submitted, for a refused retry of an executed operation when the store has no isClaimed", async () => {
    const memory = createInMemoryCantonPrivyReplayStore();
    const policy = pausablePolicy();
    const setup = await preparedAndSigned(policy, {
      replayStore: { claim: (input) => memory.claim(input) },
    });
    await expect(setup.execute()).resolves.toMatchObject({ status: 200 });
    policy.open = false;
    const retried = await setup.execute();
    expect(retried).toMatchObject({ body: { error: { code: -32002 } } });
    expect(JSON.stringify(retried.body)).not.toContain('"submitted":false');
    expect(setup.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses a binding token that carries no commands (an older release's), before the claim", async () => {
    const key = await createEd25519Key();
    const replayStore = createInMemoryCantonPrivyReplayStore();
    const claim = vi.spyOn(replayStore, "claim");
    const policy = pausablePolicy();
    const { backend, ledger } = await createTestBackend({
      policy: { commands: policy },
      replayStore,
    });
    const prepared = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      scheme: V3,
      maxRecordTime: new Date(Date.now() + 60_000).toISOString(),
    });
    // What an instance on the previous release issued for a personal operation: no commands in the state.
    const previous = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore,
    });
    const issued = await previous.issue({
      requestId: "cmd-1",
      purpose: "interactive-submission",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex: prepared.preparedTransactionHashHex,
      context: { commandId: "cmd-1", hashingSchemeVersion: V3 },
      state: {
        preparedTransaction: prepared.preparedTransaction,
        hashingSchemeVersion: V3,
        commandId: "cmd-1",
      },
      notAfterMs: Date.now() + 60_000,
    });
    const executed = await backend.handle(
      envelope("execute", key, {
        operationId: issued.operationId,
        requestId: issued.requestId,
        bindingToken: issued.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: bytesToBase64(
          await key.sign(fromHex(prepared.preparedTransactionHashHex)),
        ),
      }),
      { type: "session" },
    );
    expect(executed).toMatchObject({
      status: 400,
      body: {
        error: {
          code: -32000,
          message:
            "The prepared operation carries no commands to check again; prepare it again.",
          data: {
            commandId: "cmd-1",
            category: "not-allowed",
            submitted: false,
          },
        },
      },
    });
    expect(policy.check).not.toHaveBeenCalled();
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(claim).not.toHaveBeenCalled();
  });

  it("refuses a server wallet's operation the same way once its policy denies", async () => {
    const key = await createEd25519Key("treasury");
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: true,
    });
    const commands = pausablePolicy();
    const { backend, ledger } = await createTestBackend({
      policy: { commands },
    });
    // Pause between prepare and execute: the server wallet's own signing step is where it lands.
    const walletPolicy = allowAllPolicy({
      authorize: vi.fn(async () => {
        commands.open = false;
        return { allow: true, decisionId: "decision-1" } as const;
      }),
    });
    const provider = await createManagedProvider({
      wallet: managedWallet(authorizationKey, adapter, {
        policy: walletPolicy,
      }),
      audience: AUDIENCE,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend,
      auth: { type: "managed", publicKeyDer: key.publicKeyDer },
    });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [MINT_OFFER_ACCEPT], commandId: "cmd-1" },
      }),
    ).rejects.toMatchObject({ code: -32000 });
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(commands.inputs.map((input) => input.operation)).toEqual([
      "prepare",
      "execute",
    ]);
  });
});
