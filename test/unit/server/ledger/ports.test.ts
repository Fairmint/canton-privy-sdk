/** The built-in ledger port over a fake `CantonLedgerApi` transport: what it sends, how it reads, how it fails. */
import { describe, expect, it } from "vitest";

import { PROTOCOL_VERSION, type Cip103Command } from "../../../../src/index.js";
import {
  isCantonLedgerPortError,
  type CantonLedgerApi,
} from "../../../../src/server.js";
import { createBuiltInLedgerPort } from "../../../../src/server/ledger/ports.js";
import { classifyLedgerFailure } from "../../../../src/internal/ledger-errors.js";
import { RPC_PROTOCOL } from "../../../../src/core/wire.js";
import { bytesToBase64 } from "../../../../src/core/encoding.js";
import {
  buildPreparedTransaction,
  createEd25519Key,
  createTestBackend,
  fromHex,
  type TestKey,
} from "../../../support/index.js";

const ALICE = `alice::1220${"4".repeat(64)}`;
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";

const mintAccept = (contractId = "00d1"): Cip103Command => ({
  ExerciseCommand: {
    templateId: MINT_OFFER,
    contractId,
    choice: "MintOffer_Accept",
    choiceArgument: {
      extraArgs: {
        context: { values: { "some/key": { tag: "AV_Text", value: "x" } } },
        meta: { values: {} },
      },
    },
  },
});

interface Call {
  readonly params: {
    readonly requestMethod: string;
    readonly resource: string;
    readonly body?: unknown;
    readonly query?: unknown;
    readonly path?: unknown;
  };
  readonly semantics: "read" | "mutation" | undefined;
}

/** A fake transport: records every call and answers with `answer(params)` (a throw fails the call). */
function fakeTransport(
  answer: (params: Call["params"]) => unknown = () => ({}),
) {
  const calls: Call[] = [];
  const ledgerApi: CantonLedgerApi = {
    async request(args, options) {
      expect(args.method).toBe("ledgerApi");
      calls.push({ params: args.params, semantics: options?.semantics });
      return answer(args.params);
    },
  };
  return { ledgerApi, calls };
}

const preparedAnswer = (scheme = "HASHING_SCHEME_VERSION_V2") => ({
  preparedTransaction: "dHg=",
  preparedTransactionHash: bytesToBase64(new Uint8Array([1, 2, 255])),
  hashingSchemeVersion: scheme,
});

function envelope(op: string, key: TestKey, params: unknown) {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
    params,
  };
}

describe("built-in ledger port", () => {
  it("prepares as the party with every command, as a read, and returns the hash as hex", async () => {
    const { ledgerApi, calls } = fakeTransport(() => preparedAnswer());
    const port = createBuiltInLedgerPort({ ledgerApi, userId: "app-user" });
    await expect(
      port.prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-1",
        commands: [mintAccept("00d1"), mintAccept("00d2")],
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
    ).resolves.toEqual({
      preparedTransaction: "dHg=",
      preparedTransactionHashHex: "0102ff",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect(calls).toEqual([
      {
        params: {
          requestMethod: "post",
          resource: "/v2/interactive-submission/prepare",
          body: {
            userId: "app-user",
            commandId: "cmd-1",
            commands: [mintAccept("00d1"), mintAccept("00d2")],
            actAs: [ALICE],
            readAs: [],
            synchronizerId: "sync::1220",
            disclosedContracts: [],
            packageIdSelectionPreference: [],
            verboseHashing: false,
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
          },
        },
        semantics: "read",
      },
    ]);
    // V2's hash cannot cover a maxRecordTime: none is sent.
    expect("maxRecordTime" in (calls[0]!.params.body as object)).toBe(false);
  });

  it("forwards maxRecordTime exactly under V3, and takes a participant that names no scheme at the requested one", async () => {
    const v3 = fakeTransport(() => preparedAnswer("HASHING_SCHEME_VERSION_V3"));
    await createBuiltInLedgerPort({
      ledgerApi: v3.ledgerApi,
      userId: "app-user",
    }).prepareSubmission({
      partyId: ALICE,
      commandId: "cmd-2",
      commands: [mintAccept()],
      disclosedContracts: [],
      synchronizerId: "sync::1220",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: "2026-11-20T12:05:00.000Z",
    });
    expect(v3.calls[0]!.params.body).toMatchObject({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: "2026-11-20T12:05:00.000Z",
    });
    const unnamed = fakeTransport(() => ({
      preparedTransaction: "dHg=",
      preparedTransactionHash: bytesToBase64(new Uint8Array([1])),
    }));
    await expect(
      createBuiltInLedgerPort({
        ledgerApi: unnamed.ledgerApi,
        userId: "u",
      }).prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-3",
        commands: [mintAccept()],
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
    ).resolves.toMatchObject({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
  });

  it("refuses an unreadable prepare answer", async () => {
    for (const answer of [
      {},
      { preparedTransaction: "dHg=", preparedTransactionHash: "" },
      {
        ...preparedAnswer(),
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V9",
      },
    ]) {
      const { ledgerApi } = fakeTransport(() => answer);
      await expect(
        createBuiltInLedgerPort({ ledgerApi, userId: "u" }).prepareSubmission({
          partyId: ALICE,
          commandId: "cmd-1",
          commands: [mintAccept()],
          disclosedContracts: [],
          synchronizerId: "sync::1220",
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        }),
      ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
    }
  });

  it("executes as a mutation with the deduplication period and a RAW Ed25519 signature", async () => {
    const { ledgerApi, calls } = fakeTransport(() => ({
      updateId: "u-1",
      completionOffset: 12,
    }));
    const port = createBuiltInLedgerPort({ ledgerApi, userId: "app-user" });
    await expect(
      port.executeSubmissionAndWait({
        partyId: ALICE,
        publicKeyFingerprint: "1220ab",
        signatureBase64: "c2ln",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-1",
        deduplicationPeriodMs: 600_250,
      }),
    ).resolves.toEqual({ updateId: "u-1", completionOffset: 12 });
    expect(calls).toEqual([
      {
        params: {
          requestMethod: "post",
          resource: "/v2/interactive-submission/executeAndWait",
          body: {
            userId: "app-user",
            preparedTransaction: "dHg=",
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
            submissionId: "op-1",
            deduplicationPeriod: {
              DeduplicationDuration: {
                value: { seconds: 600, nanos: 250_000_000 },
              },
            },
            partySignatures: {
              signatures: [
                {
                  party: ALICE,
                  signatures: [
                    {
                      signature: "c2ln",
                      signedBy: "1220ab",
                      format: "SIGNATURE_FORMAT_RAW",
                      signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
                    },
                  ],
                },
              ],
            },
          },
        },
        semantics: "mutation",
      },
    ]);
    await expect(
      port.executeSubmissionAndWait({
        partyId: ALICE,
        publicKeyFingerprint: "1220ab",
        signatureBase64: "c2ln",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-2",
        deduplicationPeriodMs: 999,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(calls).toHaveLength(1);
  });

  it("reads as reads, and answers later paged reads 404 once the participant does not serve them", async () => {
    for (const status of [404, 405, 501]) {
      const { ledgerApi, calls } = fakeTransport((params) => {
        if (params.resource.endsWith("-page")) throw { status };
        return { offset: 7 };
      });
      const port = createBuiltInLedgerPort({ ledgerApi, userId: "u" });
      await expect(
        port.read({ requestMethod: "get", resource: "/v2/state/ledger-end" }),
      ).resolves.toEqual({ offset: 7 });
      const paged = {
        requestMethod: "post",
        resource: "/v2/state/active-contracts-page",
        body: {},
      } as const;
      await expect(port.read(paged)).rejects.toMatchObject({ status });
      await expect(port.read(paged)).rejects.toMatchObject({ status: 404 });
      await expect(
        port.read({
          requestMethod: "post",
          resource: "/v2/state/active-contracts",
          body: { activeAtOffset: 7 },
        }),
      ).resolves.toEqual({ offset: 7 });
      expect(
        calls.map((call) => [call.params.resource, call.semantics]),
      ).toEqual([
        ["/v2/state/ledger-end", "read"],
        ["/v2/state/active-contracts-page", "read"],
        ["/v2/state/active-contracts", "read"],
      ]);
    }
    // Another failure of the paged read does not stop the next one.
    let fail = true;
    const { ledgerApi, calls } = fakeTransport(() => {
      if (fail) throw { status: 503 };
      return [];
    });
    const port = createBuiltInLedgerPort({ ledgerApi, userId: "u" });
    const paged = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    } as const;
    await expect(port.read(paged)).rejects.toMatchObject({ status: 503 });
    fail = false;
    await expect(port.read(paged)).resolves.toEqual([]);
    expect(calls).toHaveLength(2);
  });

  it("answers the paged read 404 when the transport rejects with a bare body (DA's client: no status), without remembering it", async () => {
    const paged = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    } as const;
    for (const rejection of [
      "HTTP method not allowed, supported methods: GET",
      undefined,
      { message: "not a Canton error" },
    ]) {
      const { ledgerApi, calls } = fakeTransport(() => {
        throw rejection;
      });
      const port = createBuiltInLedgerPort({ ledgerApi, userId: "u" });
      await expect(port.read(paged)).rejects.toMatchObject({ status: 404 });
      await expect(port.read(paged)).rejects.toMatchObject({ status: 404 });
      expect(calls).toHaveLength(2);
    }
    // A thrown Error, a Canton error or an error code is a failure, never "unserved".
    for (const rejection of [
      Object.assign(new Error("timed out"), { name: "TimeoutError" }),
      { code: "PERMISSION_DENIED", grpcCodeValue: 7 },
      { code: 14, message: "unavailable", details: [] },
    ]) {
      const { ledgerApi } = fakeTransport(() => {
        throw rejection;
      });
      const error: unknown = await createBuiltInLedgerPort({
        ledgerApi,
        userId: "u",
      })
        .read(paged)
        .catch((thrown: unknown) => thrown);
      expect(isCantonLedgerPortError(error)).toBe(true);
      expect((error as { status?: number }).status).toBeUndefined();
    }
    // Another read is never answered 404 for a bare body.
    const { ledgerApi } = fakeTransport(() => {
      throw "Not Found";
    });
    const error: unknown = await createBuiltInLedgerPort({
      ledgerApi,
      userId: "u",
    })
      .read({
        requestMethod: "post",
        resource: "/v2/state/active-contracts",
        body: {},
      })
      .catch((thrown: unknown) => thrown);
    expect((error as { status?: number }).status).toBeUndefined();
  });

  it("keeps a timeout or network failure's category through the port error that wraps it", async () => {
    const named = (name: string) =>
      Object.assign(new Error(`failed: ${name}`), { name });
    for (const [name, category] of [
      ["TimeoutError", "timeout"],
      ["AbortError", "timeout"],
      ["NetworkError", "unavailable"],
    ] as const) {
      const { ledgerApi } = fakeTransport(() => {
        throw named(name);
      });
      const port = createBuiltInLedgerPort({ ledgerApi, userId: "u" });
      const readError: unknown = await port
        .read({ requestMethod: "get", resource: "/v2/state/ledger-end" })
        .catch((thrown: unknown) => thrown);
      const prepareError: unknown = await port
        .prepareSubmission({
          partyId: ALICE,
          commandId: "cmd-1",
          commands: [mintAccept()],
          disclosedContracts: [],
          synchronizerId: "sync::1220",
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        })
        .catch((thrown: unknown) => thrown);
      for (const error of [readError, prepareError]) {
        expect(error).toMatchObject({ name: "CantonLedgerPortError" });
        expect(classifyLedgerFailure(error).category).toBe(category);
      }
    }
  });

  it("asks for the party's connected synchronizers (none: the participant's own) and returns the unique ids", async () => {
    const { ledgerApi, calls } = fakeTransport(() => ({
      connectedSynchronizers: [
        { synchronizerId: "a::1220" },
        { synchronizerId: "a::1220" },
        { synchronizerId: "b::1220" },
        { synchronizerAlias: "no-id" },
      ],
    }));
    const port = createBuiltInLedgerPort({
      ledgerApi,
      userId: "u",
      identityProviderId: "idp-1",
    });
    await expect(
      port.connectedSynchronizers({ partyId: ALICE }),
    ).resolves.toEqual(["a::1220", "b::1220"]);
    await port.connectedSynchronizers();
    expect(calls.map((call) => call.params)).toEqual([
      {
        requestMethod: "get",
        resource: "/v2/state/connected-synchronizers",
        query: { party: ALICE, identityProviderId: "idp-1" },
      },
      {
        requestMethod: "get",
        resource: "/v2/state/connected-synchronizers",
        query: { identityProviderId: "idp-1" },
      },
    ]);
    await expect(
      createBuiltInLedgerPort({
        ledgerApi: fakeTransport(() => ({ unexpected: true })).ledgerApi,
        userId: "u",
      }).connectedSynchronizers(),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
  });

  it("wraps what the transport throws into a port error, keeping it as the cause", async () => {
    const prepare = (thrown: unknown) =>
      createBuiltInLedgerPort({
        ledgerApi: fakeTransport(() => {
          throw thrown;
        }).ledgerApi,
        userId: "u",
      }).prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-1",
        commands: [mintAccept()],
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      });
    const execute = (thrown: unknown) =>
      createBuiltInLedgerPort({
        ledgerApi: fakeTransport(() => {
          throw thrown;
        }).ledgerApi,
        userId: "u",
      }).executeSubmissionAndWait({
        partyId: ALICE,
        publicKeyFingerprint: "1220ab",
        signatureBase64: "c2ln",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-1",
        deduplicationPeriodMs: 600_000,
      });
    // DA's LedgerClient rejects with the bare JsCantonError body: no status.
    const daBody = {
      code: "DUPLICATE_COMMAND",
      cause: `A command with the given command id has already been successfully processed for ${ALICE}`,
      context: { party: ALICE },
      errorCategory: 7,
      grpcCodeValue: 6,
      definiteAnswer: true,
      retryInfo: "1 second",
    };
    const fromDa = await execute(daBody).catch((error: unknown) => error);
    expect(isCantonLedgerPortError(fromDa)).toBe(true);
    expect(fromDa).toMatchObject({
      cantonError: {
        code: "DUPLICATE_COMMAND",
        errorCategory: 7,
        grpcCodeValue: 6,
        definiteAnswer: true,
        retryInfo: "1 second",
      },
      cause: daBody,
    });
    // Only the decision fields are copied: never the participant's text or context, which name parties.
    expect(
      JSON.stringify((fromDa as { cantonError: unknown }).cantonError),
    ).not.toContain("alice");
    expect(String((fromDa as Error).message)).not.toContain("alice");
    expect(fromDa).not.toHaveProperty("outcomeUnknown");
    // An error with a status and a node-style Canton body.
    await expect(
      prepare(
        Object.assign(new Error("HTTP 409"), {
          status: 409,
          context: { code: "SEQUENCER_BACKPRESSURE" },
        }),
      ),
    ).rejects.toMatchObject({
      status: 409,
      cantonError: { code: "SEQUENCER_BACKPRESSURE" },
    });
    // A failure that says nothing the participant answered: unknown on a mutation, not on a read.
    const lost = new TypeError("fetch failed");
    await expect(execute(lost)).rejects.toMatchObject({
      outcomeUnknown: true,
      cause: lost,
    });
    const notSent = await prepare(lost).catch((error: unknown) => error);
    expect(isCantonLedgerPortError(notSent)).toBe(true);
    expect(notSent).not.toHaveProperty("outcomeUnknown");
    // A transport's own port error flag is kept.
    await expect(
      execute({ status: 502, outcomeUnknown: true }),
    ).rejects.toMatchObject({ status: 502, outcomeUnknown: true });
  });

  it("drives the backend end to end; a replay the participant refuses (DA's bare body) is -32002", async () => {
    const key = await createEd25519Key();
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
    });
    let executes = 0;
    const { ledgerApi, calls } = fakeTransport((params) => {
      if (params.resource.endsWith("/prepare")) {
        return {
          preparedTransaction: built.preparedTransaction,
          preparedTransactionHash: bytesToBase64(
            fromHex(built.preparedTransactionHashHex),
          ),
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        };
      }
      executes += 1;
      if (executes > 1) {
        throw { code: "DUPLICATE_COMMAND", grpcCodeValue: 6, errorCategory: 7 };
      }
      return { updateId: "u-1", completionOffset: 3 };
    });
    const ledger = createBuiltInLedgerPort({ ledgerApi, userId: "app-user" });
    // Two instances, each with its own in-memory replay store: only the ledger can refuse the second execute.
    const first = await createTestBackend({ ledger: ledger as never });
    const second = await createTestBackend({ ledger: ledger as never });
    const prepared = await first.backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-1",
        commands: [mintAccept()],
      }),
      { type: "session" },
    );
    const op = (prepared.body as { result: Record<string, string> }).result;
    const submission = envelope("execute", key, {
      operationId: op["operationId"],
      requestId: op["requestId"],
      bindingToken: op["bindingToken"],
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(op["payloadHex"] ?? "")),
      ),
    });
    await expect(
      first.backend.handle(submission, { type: "session" }),
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      second.backend.handle(submission, { type: "session" }),
    ).resolves.toMatchObject({
      body: {
        error: {
          code: -32002,
          data: { category: "duplicate", cantonErrorId: "DUPLICATE_COMMAND" },
        },
      },
    });
    const executeBodies = calls
      .filter((call) => call.params.resource.endsWith("/executeAndWait"))
      .map((call) => call.params.body as { deduplicationPeriod: unknown });
    expect(executeBodies).toHaveLength(2);
    for (const body of executeBodies) {
      expect(body.deduplicationPeriod).toEqual({
        DeduplicationDuration: { value: { seconds: 600, nanos: 0 } },
      });
    }
  });

  it("drives the backend, which refuses a participant hash of another transaction before anything is signed", async () => {
    const key = await createEd25519Key();
    const executed = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "what the participant would execute",
    });
    const shown = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "what the participant claims the party signs",
    });
    const { ledgerApi, calls } = fakeTransport(() => ({
      preparedTransaction: executed.preparedTransaction,
      preparedTransactionHash: bytesToBase64(
        fromHex(shown.preparedTransactionHashHex),
      ),
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    }));
    const ledger = createBuiltInLedgerPort({ ledgerApi, userId: "app-user" });
    const { backend } = await createTestBackend({ ledger: ledger as never });
    await expect(
      backend.handle(
        envelope("prepare", key, {
          commandId: "cmd-1",
          commands: [mintAccept()],
        }),
        { type: "session" },
      ),
    ).resolves.toMatchObject({
      status: 500,
      body: { error: { code: -32603, data: { submitted: false } } },
    });
    expect(calls.map((call) => call.params.resource)).toEqual([
      "/v2/interactive-submission/prepare",
    ]);
  });
});
