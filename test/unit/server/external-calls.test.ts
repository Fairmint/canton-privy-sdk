/**
 * Hashing scheme V4 (Canton 3.6): the backend prepares under it as under V3 (with `maxRecordTime`), reads every external
 * call of the transaction from the bytes it hashed, returns them with the operation, and the approval shows each in full
 * before anything is signed.
 */
import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { describe, expect, it, vi } from "vitest";

import {
  describeCantonPrivySigningIntent,
  PROTOCOL_VERSION,
  type CantonPrivySigningIntent,
  type Cip103Command,
} from "../../../src/index.js";
import {
  createCantonPrivyFetchTransport,
  createCantonPrivyProvider,
} from "../../../src/browser.js";
import {
  createInMemoryCantonPrivyReplayStore,
  type CantonLedgerPort,
  type CantonPrivyServerErrorEvent,
  type CantonPrivyServerOptions,
} from "../../../src/server.js";
import { bytesToBase64 } from "../../../src/core/encoding.js";
import { RPC_PROTOCOL } from "../../../src/core/wire.js";
import { createCantonPrivyOperationIssuer } from "../../../src/internal/issuer.js";
import { createCantonPrivyProvider as createManagedProvider } from "../../../src/server/managed/provider.js";
import { readPreparedExternalCalls } from "../../../src/internal/prepared-transaction.js";
import { checkPreparedTransaction } from "../../../src/server/prepared-hash.js";
import type { BackendContext } from "../../../src/server/backend/context.js";
import { externalCallRefusal } from "../../../src/server/backend/prepare.js";
import { CantonProviderError } from "../../../src/core/rpc-errors.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  TEST_EXTERNAL_CALL,
  allowAllPolicy,
  buildPreparedTransaction,
  createAuthorizationKey,
  createEd25519Key,
  createManagedAdapter,
  createTestBackend,
  createTestLedger,
  fromHex,
  managedWallet,
  privyCantonWallet,
  signRawHashWith,
  toHex,
  type TestExternalCall,
  type TestKey,
} from "../../support/index.js";
import { CAPTURED_V4_PREPARED_TRANSACTIONS } from "../../vectors/prepared-transactions.js";

type Prepared = Awaited<ReturnType<CantonLedgerPort["prepareSubmission"]>>;
type PrepareInput = Parameters<CantonLedgerPort["prepareSubmission"]>[0];

const V4 = "HASHING_SCHEME_VERSION_V4";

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

/** A second call, with no config or input (as a Canton 3.6.4 participant prepares some). */
const EMPTY_CALL: TestExternalCall = Object.freeze({
  extensionId: "test-extension",
  functionId: "now",
  config: "",
  input: "",
  output: "0001",
});

/**
 * What a captured transaction says, read with the proto schema alone (not through the code under test): its subject,
 * and every external call of every exercise node, in node order, the bytes as lowercase hex.
 */
function independentRead(preparedTransaction: string) {
  const proto = PreparedTransaction.fromBinary(
    Uint8Array.from(atob(preparedTransaction), (char) => char.charCodeAt(0)),
  );
  const calls = (proto.transaction?.nodes ?? []).flatMap((node) => {
    const type =
      node.versionedNode.oneofKind === "v1"
        ? node.versionedNode.v1.nodeType
        : undefined;
    return type?.oneofKind === "exercise"
      ? type.exercise.externalCallResults.map((call) => ({
          extensionId: call.extensionId,
          functionId: call.functionId,
          config: toHex(call.config),
          input: toHex(call.input),
          output: toHex(call.output),
        }))
      : [];
  });
  const synchronizerId = proto.metadata?.synchronizerId ?? "";
  return {
    partyId: proto.metadata?.submitterInfo?.actAs[0] ?? "",
    commandId: proto.metadata?.submitterInfo?.commandId ?? "",
    // The participant names the physical synchronizer: requested by its logical id.
    synchronizerId: synchronizerId.replace(/::\d+-\d+$/u, ""),
    calls,
  };
}

function envelope(op: string, key: TestKey, params: unknown) {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
    params,
  };
}

/** A user provider over a V4 backend whose participant answers `answer` to every prepare. */
async function userSigned(
  answer: (input: PrepareInput) => Prepared | Promise<Prepared>,
) {
  const key = await createEd25519Key();
  const ledger = createTestLedger();
  ledger.prepareSubmission.mockImplementation(async (input) => answer(input));
  const errors: CantonPrivyServerErrorEvent[] = [];
  const { backend } = await createTestBackend({
    ledger,
    hashingSchemeVersion: V4,
    onError: (event) => errors.push(event),
  });
  const intents: CantonPrivySigningIntent[] = [];
  const appConfirm = vi.fn(async (intent: CantonPrivySigningIntent) => {
    intents.push(intent);
    return true;
  });
  const signRawHash = signRawHashWith(key);
  const provider = await createCantonPrivyProvider({
    audience: AUDIENCE,
    wallet: {
      kind: "user",
      privyWallet: privyCantonWallet(key),
      signRawHash,
      appConfirm,
    },
    partyId: key.partyId,
    networkId: "canton:devnet",
    transport: createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: async (_url, init) => {
        const response = await backend.handle(
          JSON.parse(String(init?.body)) as Record<string, unknown>,
          { type: "session" },
        );
        return new Response(JSON.stringify(response.body), {
          status: response.status,
        });
      },
    }),
  });
  return { ledger, errors, intents, appConfirm, signRawHash, provider };
}

/** The participant's V4 answer: the request's transaction, its maxRecordTime written in, making `calls`. */
function answering(calls: readonly TestExternalCall[]) {
  return (input: PrepareInput) =>
    buildPreparedTransaction({
      partyId: input.partyId,
      commandId: input.commandId,
      synchronizerId: input.synchronizerId,
      scheme: input.hashingSchemeVersion,
      ...(input.maxRecordTime !== undefined
        ? { maxRecordTime: input.maxRecordTime }
        : {}),
      externalCalls: calls,
    });
}

const request = {
  method: "prepareExecuteAndWait",
  params: { commands: [MINT_OFFER_ACCEPT], commandId: "cmd-1" },
};

describe("V4 transactions captured from a Canton 3.6.4 participant", () => {
  it.each(CAPTURED_V4_PREPARED_TRANSACTIONS)(
    "recomputes the participant's V4 hash of $id and reads every external call it makes",
    async (fixture) => {
      const read = independentRead(fixture.preparedTransaction);
      await expect(
        checkPreparedTransaction(
          fixture.preparedTransaction,
          V4,
          fixture.expected.hash,
          read,
        ),
      ).resolves.toMatchObject({ ok: true, hashHex: fixture.expected.hash });
      expect(readPreparedExternalCalls(fixture.preparedTransaction)).toEqual({
        ok: true,
        externalCalls: read.calls,
      });
    },
  );

  it("reads the calls the vectors make: below the root, twice, empty bytes and a long output, and none in the control", () => {
    const calls = new Map(
      CAPTURED_V4_PREPARED_TRANSACTIONS.map((fixture) => {
        const read = readPreparedExternalCalls(fixture.preparedTransaction);
        if (!read.ok) throw new Error(`${fixture.id} unreadable`);
        return [fixture.id, read.externalCalls] as const;
      }),
    );
    expect(calls.get("v4-external-call")).toEqual([TEST_EXTERNAL_CALL]);
    expect(calls.get("v4-external-call-twice")).toHaveLength(2);
    expect(calls.get("v4-external-call-in-child")).toHaveLength(1);
    expect(calls.get("v4-external-call-empty-config-and-input")).toEqual([
      expect.objectContaining({ config: "", input: "" }),
    ]);
    expect(calls.get("v4-external-call-long-output")?.[0]?.output).toHaveLength(
      600,
    );
    expect(calls.get("v4-exercise-consuming")).toEqual([]);
  });

  it("cannot verify a transaction that makes an external call under V3", async () => {
    for (const fixture of CAPTURED_V4_PREPARED_TRANSACTIONS.filter(
      (vector) => vector.id !== "v4-exercise-consuming",
    )) {
      await expect(
        checkPreparedTransaction(
          fixture.preparedTransaction,
          "HASHING_SCHEME_VERSION_V3",
          fixture.expected.hash,
          independentRead(fixture.preparedTransaction),
        ),
      ).resolves.toMatchObject({ ok: false, reason: "unverifiable" });
    }
  });
});

describe("a V4 backend", () => {
  it("sends the expiry as maxRecordTime, shows every external call before the user signs, and executes", async () => {
    let built: Prepared | undefined;
    const setup = await userSigned(async (input) => {
      built = await answering([TEST_EXTERNAL_CALL, EMPTY_CALL])(input);
      return built;
    });
    await expect(setup.provider.request(request)).resolves.toMatchObject({
      tx: { status: "executed" },
    });
    const asked = setup.ledger.prepareSubmission.mock.calls[0]![0];
    expect(asked.hashingSchemeVersion).toBe(V4);
    expect(asked.maxRecordTime).toEqual(expect.any(String));
    const [intent] = setup.intents;
    if (intent?.kind !== "transaction") throw new Error("no transaction");
    expect(intent.prepared.externalCalls).toEqual([
      TEST_EXTERNAL_CALL,
      EMPTY_CALL,
    ]);
    const described = describeCantonPrivySigningIntent(intent);
    expect(described.description).toContain(
      "The transaction also makes 2 external calls to the participant's extensions, shown below; the wallet does not interpret them.",
    );
    expect(described.lines).toEqual(
      expect.arrayContaining([
        [
          "External call 1 of 2",
          'Function "echo" of extension "test-extension"',
        ],
        ["External call 1 config", "00ff"],
        ["External call 1 input", "deadbeef"],
        ["External call 1 output", TEST_EXTERNAL_CALL.output],
        [
          "External call 2 of 2",
          'Function "now" of extension "test-extension"',
        ],
        ["External call 2 config", "(empty)"],
        ["External call 2 input", "(empty)"],
        ["External call 2 output", "0001"],
      ]),
    );
    expect(setup.signRawHash).toHaveBeenCalledWith(
      expect.objectContaining({
        hash: `0x${built!.preparedTransactionHashHex}`,
      }),
    );
    expect(setup.ledger.executeSubmissionAndWait).toHaveBeenCalledWith(
      expect.objectContaining({
        preparedTransaction: built!.preparedTransaction,
        hashingSchemeVersion: V4,
      }),
    );
    expect(setup.errors).toEqual([]);
  });

  it("asks a server wallet's policy with every external call", async () => {
    const key = await createEd25519Key("treasury");
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: true,
    });
    const policy = allowAllPolicy();
    const ledger = createTestLedger({ externalCalls: [TEST_EXTERNAL_CALL] });
    const { backend } = await createTestBackend({
      ledger,
      hashingSchemeVersion: V4,
    });
    const provider = await createManagedProvider({
      wallet: managedWallet(authorizationKey, adapter, { policy }),
      audience: AUDIENCE,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend,
      auth: { type: "managed", publicKeyDer: key.publicKeyDer },
    });
    await expect(provider.request(request)).resolves.toMatchObject({
      tx: { status: "executed" },
    });
    const intent = vi.mocked(policy.authorize).mock.calls[0]?.[0];
    expect(
      intent?.kind === "transaction" ? intent.prepared.externalCalls : [],
    ).toEqual([TEST_EXTERNAL_CALL]);
  });

  it("returns no externalCalls for a V4 transaction that makes none", async () => {
    const setup = await userSigned(answering([]));
    await expect(setup.provider.request(request)).resolves.toMatchObject({
      tx: { status: "executed" },
    });
    const [intent] = setup.intents;
    if (intent?.kind !== "transaction") throw new Error("no transaction");
    expect(intent.prepared).not.toHaveProperty("externalCalls");
    expect(
      describeCantonPrivySigningIntent(intent).lines.some(([label]) =>
        label.startsWith("External call"),
      ),
    ).toBe(false);
  });

  it("refuses external calls too large to show, and a transaction without maxRecordTime, before anything is signed", async () => {
    for (const [answer, message] of [
      [
        answering([{ ...TEST_EXTERNAL_CALL, output: "ab".repeat(8_193) }]),
        "The prepared transaction's external calls are too large to show; nothing was signed.",
      ],
      [
        answering(Array.from({ length: 33 }, () => TEST_EXTERNAL_CALL)),
        "The prepared transaction's external calls are too large to show; nothing was signed.",
      ],
      [
        // A participant that drops the requested maxRecordTime: V4 signs it, so it is required.
        (input: PrepareInput) =>
          buildPreparedTransaction({
            partyId: input.partyId,
            commandId: input.commandId,
            synchronizerId: input.synchronizerId,
            scheme: V4,
          }),
        "The prepared transaction is not the requested command's; nothing was signed.",
      ],
    ] as const) {
      const setup = await userSigned(answer);
      await expect(setup.provider.request(request)).rejects.toMatchObject({
        code: -32000,
        data: { commandId: "cmd-1", submitted: false, backendCode: -32603 },
      });
      expect(setup.errors[0]).toMatchObject({
        op: "prepare",
        code: -32603,
        message,
      });
      expect(setup.appConfirm).not.toHaveBeenCalled();
      expect(setup.signRawHash).not.toHaveBeenCalled();
      expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    }
  });

  it("refuses to execute a binding token that shows other external calls than its transaction makes", async () => {
    const key = await createEd25519Key();
    const prepared = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      scheme: V4,
      maxRecordTime: new Date(Date.now() + 60_000).toISOString(),
      externalCalls: [TEST_EXTERNAL_CALL],
    });
    const errors: CantonPrivyServerErrorEvent[] = [];
    const { backend, ledger } = await createTestBackend({
      hashingSchemeVersion: V4,
      onError: (event) => errors.push(event),
    });
    // A token minted with the backend's own secret (a leaked secret, or a bug) that shows none, or another call.
    const forger = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    for (const externalCalls of [
      [],
      [{ ...TEST_EXTERNAL_CALL, output: "00" }],
    ]) {
      const forged = await forger.issue({
        requestId: "cmd-1",
        purpose: "interactive-submission",
        partyId: key.partyId,
        publicKeyDer: key.publicKeyDer,
        synchronizerId: SYNCHRONIZER,
        payloadHex: prepared.preparedTransactionHashHex,
        context: { commandId: "cmd-1", hashingSchemeVersion: V4 },
        externalCalls,
        state: {
          preparedTransaction: prepared.preparedTransaction,
          hashingSchemeVersion: V4,
          commandId: "cmd-1",
        },
        notAfterMs: Date.now() + 60_000,
      });
      const executed = await backend.handle(
        envelope("execute", key, {
          operationId: forged.operationId,
          requestId: forged.requestId,
          bindingToken: forged.bindingToken,
          publicKeyDer: key.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(fromHex(prepared.preparedTransactionHashHex)),
          ),
        }),
        { type: "session" },
      );
      expect(executed).toMatchObject({
        status: 500,
        body: {
          error: {
            code: -32603,
            message: "The prepared operation does not match its transaction.",
            data: {
              commandId: "cmd-1",
              submitted: false,
              category: "integrity",
            },
          },
        },
      });
    }
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(errors.map((event) => (event.cause as Error).message)).toEqual([
      "The prepared transaction's external calls differ from the operation's.",
      "The prepared transaction's external calls differ from the operation's.",
    ]);
  });
});

describe("the externalCalls option", () => {
  const OTHER_CALL: TestExternalCall = Object.freeze({
    ...TEST_EXTERNAL_CALL,
    extensionId: "other-extension",
  });

  const REFUSAL = {
    code: -32000,
    message:
      "The prepared transaction makes an external call this server does not allow; nothing was submitted.",
    data: {
      category: "not-allowed",
      submitted: false,
      backendCode: "EXTERNAL_CALL_REFUSED",
    },
  };

  /** A V4 backend under `externalCalls`, whose participant's transactions make `calls` (and `childCalls` below). */
  async function preparing(
    externalCalls: CantonPrivyServerOptions<unknown>["externalCalls"],
    calls: readonly TestExternalCall[],
    childCalls: readonly TestExternalCall[] = [],
    replayStore = createInMemoryCantonPrivyReplayStore(),
  ) {
    const key = await createEd25519Key();
    const errors: CantonPrivyServerErrorEvent[] = [];
    const { backend, ledger } = await createTestBackend({
      ledger: createTestLedger({
        externalCalls: calls,
        childExternalCalls: childCalls,
      }),
      hashingSchemeVersion: V4,
      ...(externalCalls !== undefined ? { externalCalls } : {}),
      replayStore,
      onError: (event) => errors.push(event),
    });
    const prepared = await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-1",
        commands: [MINT_OFFER_ACCEPT],
      }),
      { type: "session" },
    );
    return { key, backend, ledger, errors, prepared };
  }

  it("refuses every call under refuse, and allows a transaction that makes none", async () => {
    const refused = await preparing("refuse", [TEST_EXTERNAL_CALL]);
    expect(refused.prepared).toMatchObject({
      status: 400,
      body: { error: REFUSAL },
    });
    expect(refused.ledger.prepareSubmission).toHaveBeenCalledTimes(1);
    expect(refused.errors).toHaveLength(1);
    expect(refused.errors[0]).toMatchObject({ op: "prepare", code: -32000 });
    expect((refused.errors[0]!.cause as Error).message).toBe(
      'External call 1 of 1 is to an extension externalCalls does not allow: "test-extension".',
    );
    // Never the call's bytes, in the answer or the cause.
    const answered = JSON.stringify(refused.prepared.body);
    for (const bytes of [
      TEST_EXTERNAL_CALL.config,
      TEST_EXTERNAL_CALL.input,
      TEST_EXTERNAL_CALL.output,
    ]) {
      expect(answered).not.toContain(bytes);
      expect((refused.errors[0]!.cause as Error).message).not.toContain(bytes);
    }
    const none = await preparing("refuse", []);
    expect(none.prepared).toMatchObject({ status: 200 });
    expect(none.prepared.body).not.toHaveProperty("result.externalCalls");
  });

  it("allows only the listed extensions, every call checked", async () => {
    const allowed = await preparing({ allowExtensions: ["test-extension"] }, [
      TEST_EXTERNAL_CALL,
    ]);
    expect(allowed.prepared).toMatchObject({
      status: 200,
      body: { result: { externalCalls: [TEST_EXTERNAL_CALL] } },
    });
    // One call allowed and one not: the transaction is refused, naming the second.
    const missed = await preparing({ allowExtensions: ["test-extension"] }, [
      TEST_EXTERNAL_CALL,
      OTHER_CALL,
    ]);
    expect(missed.prepared).toMatchObject({ body: { error: REFUSAL } });
    expect((missed.errors[0]!.cause as Error).message).toBe(
      'External call 2 of 2 is to an extension externalCalls does not allow: "other-extension".',
    );
    // An empty list refuses every call; the match is exact.
    for (const externalCalls of [
      { allowExtensions: [] },
      { allowExtensions: ["Test-Extension", "test-extension "] },
    ]) {
      const refused = await preparing(externalCalls, [TEST_EXTERNAL_CALL]);
      expect(refused.prepared).toMatchObject({ body: { error: REFUSAL } });
    }
    // Omitted: every call is allowed and shown.
    const omitted = await preparing(undefined, [OTHER_CALL]);
    expect(omitted.prepared).toMatchObject({
      status: 200,
      body: { result: { externalCalls: [OTHER_CALL] } },
    });
  });

  it("checks a call made below a root", async () => {
    const refused = await preparing(
      { allowExtensions: ["test-extension"] },
      [TEST_EXTERNAL_CALL],
      [OTHER_CALL],
    );
    expect(refused.prepared).toMatchObject({ body: { error: REFUSAL } });
    expect((refused.errors[0]!.cause as Error).message).toBe(
      'External call 2 of 2 is to an extension externalCalls does not allow: "other-extension".',
    );
    const allowed = await preparing(
      { allowExtensions: ["other-extension", "test-extension"] },
      [],
      [OTHER_CALL],
    );
    expect(allowed.prepared).toMatchObject({
      status: 200,
      body: { result: { externalCalls: [OTHER_CALL] } },
    });
    // Digital Asset's vector whose call is made in a child node: the check reads it like a root's.
    const child = CAPTURED_V4_PREPARED_TRANSACTIONS.find(
      (fixture) => fixture.id === "v4-external-call-in-child",
    )!;
    const read = readPreparedExternalCalls(child.preparedTransaction);
    if (!read.ok) throw new Error("unreadable");
    const contextAllowing = (extensions: readonly string[]) =>
      ({
        externalCallExtensions: new Set(extensions),
        fail: (
          code: number,
          message: string,
          data?: Readonly<Record<string, unknown>>,
        ) => new CantonProviderError(code, message, data),
      }) as unknown as BackendContext<unknown>;
    expect(
      externalCallRefusal(
        contextAllowing(["other-extension"]),
        read.externalCalls,
      ),
    ).toMatchObject(REFUSAL);
    expect(
      externalCallRefusal(
        contextAllowing(["test-extension"]),
        read.externalCalls,
      ),
    ).toBeUndefined();
  });

  it("checks again at execute, under the option in force then, before the replay claim", async () => {
    // One replay store for both instances, so a claim the refusing one spent would stop the allowing one.
    const replayStore = {
      ...createInMemoryCantonPrivyReplayStore(),
      shared: true as const,
    };
    const claim = vi.spyOn(replayStore, "claim");
    const first = await preparing(
      undefined,
      [TEST_EXTERNAL_CALL],
      [],
      replayStore,
    );
    expect(first.prepared).toMatchObject({ status: 200 });
    const operation = (
      first.prepared.body as {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      }
    ).result;
    // Another instance (same secret and audience) whose option refuses the call.
    const errors: CantonPrivyServerErrorEvent[] = [];
    const { backend, ledger } = await createTestBackend({
      hashingSchemeVersion: V4,
      externalCalls: { allowExtensions: ["other-extension"] },
      replayStore,
      onError: (event) => errors.push(event),
    });
    const submission = {
      operationId: operation.operationId,
      requestId: operation.requestId,
      bindingToken: operation.bindingToken,
      publicKeyDer: first.key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await first.key.sign(fromHex(operation.payloadHex)),
      ),
    };
    const executed = await backend.handle(
      envelope("execute", first.key, submission),
      { type: "session" },
    );
    expect(executed).toMatchObject({
      status: 400,
      body: {
        error: {
          ...REFUSAL,
          data: { ...REFUSAL.data, commandId: "cmd-1" },
        },
      },
    });
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(errors[0]).toMatchObject({
      op: "execute",
      code: -32000,
      backendCode: "EXTERNAL_CALL_REFUSED",
    });
    expect(claim).not.toHaveBeenCalled();
    // Refused before the claim: the instance that allows it still executes the same submission.
    await expect(
      first.backend.handle(envelope("execute", first.key, submission), {
        type: "session",
      }),
    ).resolves.toMatchObject({ status: 200 });
    expect(first.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses an invalid option when the server is created", async () => {
    for (const externalCalls of [
      null,
      "allow",
      "REFUSE",
      [],
      {},
      { allowExtensions: "test-extension" },
      { allowExtensions: [""] },
      { allowExtensions: [7] },
      { allowExtensions: ["x".repeat(257)] },
      { allowExtensions: ["test-extension"], allowFunctions: ["echo"] },
    ]) {
      await expect(
        createTestBackend({ externalCalls: externalCalls as never }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message:
          'externalCalls must be "refuse" or { allowExtensions }, a list of extension IDs of 1 to 256 characters.',
      });
    }
  });
});
