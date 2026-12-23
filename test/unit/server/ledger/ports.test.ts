/** The built-in ledger port over a fake `CantonLedgerApi` transport: what it sends, how it reads, how it fails. */
import { describe, expect, it } from "vitest";

import { PROTOCOL_VERSION, type Cip103Command } from "../../../../src/index.js";
import {
  createInMemoryCantonPrivyReplayStore,
  createLedgerApiFetch,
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

const mintAccept = (
  contractId = "00d100000000000000000000000000000000000000000000000000000000000000",
): Cip103Command => ({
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
  it("passes the caller's signal to the prepare and to every read", async () => {
    const { signal } = new AbortController();
    const seen: [string, AbortSignal | undefined][] = [];
    const port = createBuiltInLedgerPort({
      userId: "app-user",
      ledgerApi: {
        async request(args, options) {
          seen.push([args.params.resource, options?.signal]);
          return preparedAnswer();
        },
      },
    });
    await port.prepareSubmission({
      partyId: ALICE,
      commandId: "cmd-1",
      commands: [mintAccept()],
      disclosedContracts: [],
      synchronizerId: "sync::1220",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      signal,
    });
    await port.read(
      { requestMethod: "get", resource: "/v2/state/ledger-end" },
      { signal },
    );
    for (const resource of [
      "/v2/state/active-contracts",
      "/v2/state/active-contracts-page",
      "/v2/events/events-by-contract-id",
    ] as const) {
      await port.read({ requestMethod: "post", resource, body: {} } as never, {
        signal,
      });
    }
    expect(seen).toEqual([
      ["/v2/interactive-submission/prepare", signal],
      ["/v2/state/ledger-end", signal],
      ["/v2/state/active-contracts", signal],
      ["/v2/state/active-contracts-page", signal],
      ["/v2/events/events-by-contract-id", signal],
    ]);
  });

  it("prepares as the party with every command, as a read, and returns the hash as hex", async () => {
    const { ledgerApi, calls } = fakeTransport(() => preparedAnswer());
    const port = createBuiltInLedgerPort({ ledgerApi, userId: "app-user" });
    await expect(
      port.prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-1",
        commands: [
          mintAccept(
            "00d100000000000000000000000000000000000000000000000000000000000000",
          ),
          mintAccept(
            "00d200000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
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
            commands: [
              mintAccept(
                "00d100000000000000000000000000000000000000000000000000000000000000",
              ),
              mintAccept(
                "00d200000000000000000000000000000000000000000000000000000000000000",
              ),
            ],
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

  it("forwards maxRecordTime exactly under V3 and V4, and takes a participant that names no scheme at the requested one", async () => {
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
    // V4 hashes the metadata as V3 does, maxRecordTime included.
    const v4 = fakeTransport(() => preparedAnswer("HASHING_SCHEME_VERSION_V4"));
    await expect(
      createBuiltInLedgerPort({
        ledgerApi: v4.ledgerApi,
        userId: "app-user",
      }).prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-4",
        commands: [mintAccept()],
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4",
        maxRecordTime: "2026-11-20T12:05:00.000Z",
      }),
    ).resolves.toMatchObject({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4",
    });
    expect(v4.calls[0]!.params.body).toMatchObject({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4",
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

  it("executes as a mutation with the deduplication period and a RAW Ed25519 signature, after reading the ledger end", async () => {
    const { ledgerApi, calls } = fakeTransport((params) =>
      params.resource === "/v2/state/ledger-end"
        ? { offset: 7 }
        : { updateId: "u-1", completionOffset: 12 },
    );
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
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
        semantics: "read",
      },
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
    expect(calls).toHaveLength(2);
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

  it("reads one contract's events as sent, tells an unserved endpoint from an unknown contract, and asks again each time", async () => {
    const byId = {
      requestMethod: "post",
      resource: "/v2/events/events-by-contract-id",
      body: { contractId: "00ab", eventFormat: { verbose: false } },
    } as const;
    const answers: (() => unknown)[] = [
      () => ({ created: {} }),
      // The contract, not the endpoint: with a status, and as DA's client rejects (the body alone).
      () => {
        throw {
          status: 404,
          cantonError: { code: "CONTRACT_EVENTS_NOT_FOUND" },
        };
      },
      () => {
        throw { code: "CONTRACT_EVENTS_NOT_FOUND", grpcCodeValue: 5 };
      },
      // The endpoint.
      () => {
        throw { status: 404 };
      },
      () => {
        throw "The requested resource could not be found.";
      },
      () => ({ created: {} }),
    ];
    const { ledgerApi, calls } = fakeTransport(() => answers.shift()?.());
    const port = createBuiltInLedgerPort({ ledgerApi, userId: "u" });
    const refusal = () =>
      port.read(byId).catch((error: unknown) => {
        const { status, cantonError } = error as {
          status?: number;
          cantonError?: { code: string };
        };
        return [status, cantonError?.code];
      });
    await expect(port.read(byId)).resolves.toEqual({ created: {} });
    expect(await refusal()).toEqual([404, "CONTRACT_EVENTS_NOT_FOUND"]);
    expect(await refusal()).toEqual([undefined, "CONTRACT_EVENTS_NOT_FOUND"]);
    expect(await refusal()).toEqual([404, undefined]);
    expect(await refusal()).toEqual([404, undefined]);
    await expect(port.read(byId)).resolves.toEqual({ created: {} });
    expect(calls).toHaveLength(6);
    for (const call of calls) {
      expect(call).toEqual({ params: byId, semantics: "read" });
    }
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

  it("classifies a timeout or network failure the port error wraps by its fields alone: nothing answered, unknown", async () => {
    const named = (name: string) =>
      Object.assign(new Error(`failed: ${name}`), { name });
    for (const [name, category] of [
      ["TimeoutError", "unknown"],
      ["AbortError", "unknown"],
      ["NetworkError", "unknown"],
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
      if (params.resource === "/v2/state/ledger-end") return { offset: 0 };
      // The earlier attempt is not among the completions (another user's, say): the outcome stays unknown.
      if (params.resource === "/v2/commands/completions") return [];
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
    const first = await createTestBackend({
      ledger: ledger as never,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    const second = await createTestBackend({
      ledger: ledger as never,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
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
    const { backend } = await createTestBackend({
      ledger: ledger as never,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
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

describe("built-in ledger port: the outcome of a deduplicated execute", () => {
  const DUPLICATE = {
    code: "DUPLICATE_COMMAND",
    cause: `A command with the given command id has already been successfully processed for ${ALICE}`,
    context: { party: ALICE },
    errorCategory: 10,
    grpcCodeValue: 6,
    definiteAnswer: false,
  };

  const completion = (
    fields: Record<string, unknown> = {},
  ): Record<string, unknown> => ({
    completionResponse: {
      Completion: {
        value: {
          commandId: "cmd-1",
          submissionId: "op-1",
          userId: "app-user",
          actAs: [ALICE],
          updateId: "u-earlier",
          offset: 21,
          synchronizerTime: { synchronizerId: "sync::1220" },
          ...fields,
        },
      },
    },
  });

  const checkpoint = (offset: number) => ({
    completionResponse: {
      OffsetCheckpoint: { value: { offset, synchronizerTimes: [] } },
    },
  });

  /**
   * A participant whose ledger end is 20 and whose execute answers DUPLICATE_COMMAND (DA's bare body); `completions`
   * answers each completions page (a throw fails it).
   */
  function deduplicating(
    completions: (body: unknown, page: number) => unknown,
    options: { readonly ledgerEnd?: () => unknown } = {},
  ) {
    let pages = 0;
    const transport = fakeTransport((params) => {
      switch (params.resource) {
        case "/v2/state/ledger-end":
          return options.ledgerEnd?.() ?? { offset: 20 };
        case "/v2/interactive-submission/executeAndWait":
          throw DUPLICATE;
        case "/v2/commands/completions":
          pages += 1;
          return completions(params.body, pages);
        default:
          throw new Error(`unexpected ${params.resource}`);
      }
    });
    const port = createBuiltInLedgerPort({
      ledgerApi: transport.ledgerApi,
      userId: "app-user",
    });
    const execute = () =>
      port.executeSubmissionAndWait({
        partyId: ALICE,
        publicKeyFingerprint: "1220ab",
        signatureBase64: "c2ln",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-1",
        deduplicationPeriodMs: 600_000,
      });
    const executes = () =>
      transport.calls.filter((call) =>
        call.params.resource.endsWith("/executeAndWait"),
      ).length;
    return { ...transport, execute, executes };
  }

  it("answers the earlier attempt's update when it succeeded, looked up from the ledger end as a read", async () => {
    const participant = deduplicating(() => [
      completion({ submissionId: "op-other", updateId: "u-other", offset: 21 }),
      completion({ offset: 22 }),
    ]);
    await expect(participant.execute()).resolves.toEqual({
      updateId: "u-earlier",
      completionOffset: 22,
    });
    expect(participant.executes()).toBe(1);
    expect(
      participant.calls.find(
        (call) => call.params.resource === "/v2/commands/completions",
      ),
    ).toEqual({
      params: {
        requestMethod: "post",
        resource: "/v2/commands/completions",
        body: { userId: "app-user", parties: [ALICE], beginExclusive: 20 },
        query: { limit: 100, stream_idle_timeout_ms: 1_000 },
      },
      semantics: "read",
    });
  });

  it("reads later pages from the last offset, at most five", async () => {
    const full = (from: number) =>
      Array.from({ length: 100 }, (_, index) =>
        completion({
          submissionId: `op-x${String(index)}`,
          offset: from + index,
        }),
      );
    const found = deduplicating((body, page) => {
      expect(body).toMatchObject({
        beginExclusive: page === 1 ? 20 : 120,
      });
      return page === 1
        ? full(21)
        : [checkpoint(121), completion({ offset: 130 })];
    });
    await expect(found.execute()).resolves.toEqual({
      updateId: "u-earlier",
      completionOffset: 130,
    });

    let pages = 0;
    const endless = deduplicating((_body, page) => {
      pages = page;
      return full(21 + (page - 1) * 100);
    });
    await expect(endless.execute()).rejects.toMatchObject({
      cantonError: { code: "DUPLICATE_COMMAND" },
    });
    expect(pages).toBe(5);
    expect(endless.executes()).toBe(1);
  });

  it("throws the duplicate (outcome unknown) when the earlier attempt is not found, failed, or the lookup fails", async () => {
    const cases: [string, (body: unknown, page: number) => unknown][] = [
      ["none", () => []],
      ["another submission", () => [completion({ submissionId: "op-2" })]],
      ["another user", () => [completion({ userId: "other-user" })]],
      ["another party", () => [completion({ actAs: ["bob::1220"] })]],
      [
        "failed",
        () => [
          completion({
            status: { code: 9, message: "DAML_INTERPRETATION_ERROR" },
            updateId: undefined,
          }),
        ],
      ],
      ["no update ID", () => [completion({ updateId: undefined })]],
      ["unreadable", () => ({ unexpected: true })],
      [
        "lookup fails",
        () => {
          throw { status: 503 };
        },
      ],
    ];
    for (const [name, completions] of cases) {
      const participant = deduplicating(completions);
      const error: unknown = await participant
        .execute()
        .catch((thrown: unknown) => thrown);
      expect(error, name).toMatchObject({
        name: "CantonLedgerPortError",
        cantonError: { code: "DUPLICATE_COMMAND" },
      });
      expect(classifyLedgerFailure(error).category, name).toBe("duplicate");
      expect(participant.executes(), name).toBe(1);
    }
  });

  it("does not look up without a ledger end read before the execute, nor for any other failure", async () => {
    for (const ledgerEnd of [
      () => {
        throw { status: 500 };
      },
      () => ({ offset: -1 }),
      () => ({}),
    ]) {
      const participant = deduplicating(() => [completion()], { ledgerEnd });
      await expect(participant.execute()).rejects.toMatchObject({
        cantonError: { code: "DUPLICATE_COMMAND" },
      });
      expect(
        participant.calls.map((call) => call.params.resource),
      ).not.toContain("/v2/commands/completions");
    }
    const { ledgerApi, calls } = fakeTransport((params) => {
      if (params.resource === "/v2/state/ledger-end") return { offset: 20 };
      throw {
        code: "CONTRACT_NOT_FOUND",
        errorCategory: 11,
        grpcCodeValue: 5,
      };
    });
    await expect(
      createBuiltInLedgerPort({
        ledgerApi,
        userId: "app-user",
      }).executeSubmissionAndWait({
        partyId: ALICE,
        publicKeyFingerprint: "1220ab",
        signatureBase64: "c2ln",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-1",
        deduplicationPeriodMs: 600_000,
      }),
    ).rejects.toMatchObject({ cantonError: { code: "CONTRACT_NOT_FOUND" } });
    expect(calls.map((call) => call.params.resource)).toEqual([
      "/v2/state/ledger-end",
      "/v2/interactive-submission/executeAndWait",
    ]);
  });

  it("drives the backend: a retried execute that ran answers executed with its update; a custom port without the lookup -32002", async () => {
    const key = await createEd25519Key();
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
    });
    let executes = 0;
    let submissionId: unknown;
    const { ledgerApi } = fakeTransport((params) => {
      switch (params.resource) {
        case "/v2/interactive-submission/prepare":
          return {
            preparedTransaction: built.preparedTransaction,
            preparedTransactionHash: bytesToBase64(
              fromHex(built.preparedTransactionHashHex),
            ),
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
          };
        case "/v2/state/ledger-end":
          return { offset: 40 };
        case "/v2/interactive-submission/executeAndWait":
          // The transport's first attempt ran but its answer was lost; its retry is deduplicated.
          executes += 1;
          submissionId = (params.body as { submissionId: unknown })
            .submissionId;
          throw DUPLICATE;
        case "/v2/commands/completions":
          return [
            {
              completionResponse: {
                Completion: {
                  value: {
                    commandId: "cmd-1",
                    submissionId,
                    userId: "app-user",
                    actAs: [key.partyId],
                    updateId: "u-ran",
                    offset: 41,
                  },
                },
              },
            },
          ];
        default:
          throw new Error(`unexpected ${params.resource}`);
      }
    });
    const builtIn = createBuiltInLedgerPort({ ledgerApi, userId: "app-user" });
    // An escape-hatch port: the same participant, without the lookup.
    const custom = {
      ...builtIn,
      async executeSubmissionAndWait(): Promise<never> {
        throw { cantonError: { code: "DUPLICATE_COMMAND", errorCategory: 10 } };
      },
    };
    const run = async (ledger: unknown) => {
      const { backend } = await createTestBackend({
        ledger: ledger as never,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      });
      const prepared = await backend.handle(
        envelope("prepare", key, {
          commandId: "cmd-1",
          commands: [mintAccept()],
        }),
        { type: "session" },
      );
      const op = (prepared.body as { result: Record<string, string> }).result;
      return backend.handle(
        envelope("execute", key, {
          operationId: op["operationId"],
          requestId: op["requestId"],
          bindingToken: op["bindingToken"],
          publicKeyDer: key.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(fromHex(op["payloadHex"] ?? "")),
          ),
        }),
        { type: "session" },
      );
    };
    await expect(run(builtIn)).resolves.toMatchObject({
      status: 200,
      body: {
        result: { commandId: "cmd-1", updateId: "u-ran", completionOffset: 41 },
      },
    });
    expect(executes).toBe(1);
    await expect(run(custom)).resolves.toMatchObject({
      body: {
        error: {
          code: -32002,
          data: { category: "duplicate", cantonErrorId: "DUPLICATE_COMMAND" },
        },
      },
    });
    expect(executes).toBe(1);
  });
});

describe("built-in ledger port: an execute whose access token fails", () => {
  const LEDGER_END = "/v2/state/ledger-end";
  const EXECUTE = "/v2/interactive-submission/executeAndWait";

  /**
   * One execute through the backend over the built-in transport. `token` answers each request's token by its resource
   * and attempt (from 1); `retries` wraps the transport as an app may; `sent` lists the resources that reached `fetch`.
   */
  async function run(options: {
    readonly token?: (resource: string, attempt: number) => string;
    readonly answer?: (resource: string) => Response | undefined;
    readonly retries?: number;
    readonly shared?: boolean;
  }) {
    const key = await createEd25519Key();
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
    });
    const sent: string[] = [];
    const attempts = new Map<string, number>();
    let current = "";
    const transport = createLedgerApiFetch({
      url: "https://participant.example",
      token: async () => {
        const token = options.token ?? (() => "tok");
        return token(current, attempts.get(current) ?? 0);
      },
      fetch: async (input) => {
        const resource = new URL(String(input)).pathname;
        sent.push(resource);
        const answered = options.answer?.(resource);
        if (answered !== undefined) return answered;
        if (resource === LEDGER_END) return Response.json({ offset: 1 });
        if (resource === EXECUTE) {
          return Response.json({ updateId: "u-1", completionOffset: 2 });
        }
        return Response.json({
          preparedTransaction: built.preparedTransaction,
          preparedTransactionHash: bytesToBase64(
            fromHex(built.preparedTransactionHashHex),
          ),
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        });
      },
    });
    const ledgerApi: CantonLedgerApi = {
      async request(args, requestOptions) {
        for (let left = options.retries ?? 0; ; left -= 1) {
          current = args.params.resource;
          attempts.set(current, (attempts.get(current) ?? 0) + 1);
          try {
            return await transport.request(args, requestOptions);
          } catch (error) {
            if (left === 0) throw error;
          }
        }
      },
    };
    const store = createInMemoryCantonPrivyReplayStore();
    const { backend } = await createTestBackend({
      ledger: createBuiltInLedgerPort({
        ledgerApi,
        userId: "app-user",
      }) as never,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      replayStore:
        options.shared === false ? store : { ...store, shared: true },
    });
    const prepared = await backend.handle(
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
    const execute = () => backend.handle(submission, { type: "session" });
    return { answer: await execute(), execute, sent };
  }

  const failFor =
    (failing: string, from = 1) =>
    (resource: string, attempt: number) => {
      if (resource === failing && attempt >= from) throw new Error("idp down");
      return "tok";
    };
  const executes = (sent: readonly string[]) =>
    sent.filter((resource) => resource === EXECUTE).length;

  it("answers not submitted, sends no execute, and spends the claim", async () => {
    for (const token of [
      failFor(LEDGER_END),
      // An invalid token is never sent either.
      (resource: string) => (resource === LEDGER_END ? "" : "tok"),
    ]) {
      const { answer, execute, sent } = await run({ token });
      expect(answer.body).toMatchObject({
        error: {
          code: -32603,
          data: {
            commandId: "cmd-1",
            submitted: false,
            category: "unavailable",
          },
        },
      });
      expect(executes(sent)).toBe(0);
      expect(sent).not.toContain(LEDGER_END);
      const again = await execute();
      expect(again.body).toMatchObject({ error: { code: -32002 } });
      expect(executes(sent)).toBe(0);
    }
  });

  it("answers outcome unknown when the replay store may not know an earlier execute", async () => {
    const { answer, sent } = await run({
      token: failFor(LEDGER_END),
      shared: false,
    });
    expect(answer.body).toMatchObject({
      error: { code: -32002, data: { category: "unavailable" } },
    });
    expect(JSON.stringify(answer.body)).not.toContain('submitted":');
    expect(executes(sent)).toBe(0);
  });

  it("still executes when the ledger end read fails for any other reason", async () => {
    const { answer, sent } = await run({
      answer: (resource) =>
        resource === LEDGER_END ? new Response("", { status: 500 }) : undefined,
    });
    expect(answer).toMatchObject({
      status: 200,
      body: { result: { updateId: "u-1" } },
    });
    expect(executes(sent)).toBe(1);
  });

  it("answers outcome unknown when only the execute's token fails", async () => {
    const { answer, sent } = await run({ token: failFor(EXECUTE) });
    expect(answer.body).toMatchObject({ error: { code: -32002 } });
    expect(JSON.stringify(answer.body)).not.toContain('submitted":');
    expect(executes(sent)).toBe(0);
  });

  it("answers outcome unknown when a retry fails on the token after an execute that was sent", async () => {
    const { answer, sent } = await run({
      retries: 1,
      token: failFor(EXECUTE, 2),
      answer: (resource) => {
        if (resource === EXECUTE) throw new TypeError("connection reset");
        return undefined;
      },
    });
    expect(answer.body).toMatchObject({ error: { code: -32002 } });
    expect(JSON.stringify(answer.body)).not.toContain('submitted":');
    expect(executes(sent)).toBe(1);
  });
});
