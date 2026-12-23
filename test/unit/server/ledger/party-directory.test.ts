/** The built-in party port over a fake `CantonLedgerApi`: request semantics, existing-party confirmation, the bounded directory. */
import { afterEach, describe, expect, it, vi } from "vitest";

import { encodeCantonPublicKey } from "@fairmint/canton-protocol/party";
import type { CantonPartyHosting } from "../../../../src/index.js";
import type { CantonLedgerApi } from "../../../../src/server.js";
import { createBuiltInPartyPort } from "../../../../src/server/ledger/party-directory.js";
import { createEd25519Key } from "../../../support/index.js";

interface Call {
  readonly requestMethod: string;
  readonly resource: string;
  readonly body?: unknown;
  readonly query?: unknown;
  readonly path?: unknown;
  readonly semantics: "read" | "mutation" | undefined;
  readonly signal: AbortSignal | undefined;
}

function fakeTransport(answer: (call: Call) => unknown) {
  const calls: Call[] = [];
  const ledgerApi: CantonLedgerApi = {
    async request(args, options) {
      const call = {
        ...args.params,
        semantics: options?.semantics,
        signal: options?.signal,
      };
      calls.push(call);
      return answer(call);
    },
  };
  return { ledgerApi, calls };
}

async function onboardingInput() {
  const key = await createEd25519Key();
  return {
    key,
    input: {
      partyId: key.partyId,
      partyHint: "alice",
      publicKeyDer: encodeCantonPublicKey(key.publicKeyDer),
      publicKeyFingerprint: key.fingerprint,
      synchronizerId: "sync::1220",
    },
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("built-in party port", () => {
  it("gives up on a participant id that never comes, and asks again on the next call", async () => {
    vi.useFakeTimers();
    const uid = `participant::1220${"a".repeat(64)}`;
    let stalled = true;
    // The first request ignores its signal and never settles.
    const { ledgerApi, calls } = fakeTransport(() =>
      stalled ? new Promise(() => undefined) : { participantId: uid },
    );
    const port = createBuiltInPartyPort({ ledgerApi });
    const outcomes = Promise.allSettled([
      port.participantId(),
      port.participantId(),
    ]);
    await vi.advanceTimersByTimeAsync(9_999);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    for (const outcome of await outcomes) {
      expect(outcome).toMatchObject({
        status: "rejected",
        reason: { code: "TRANSPORT_FAILED" },
      });
    }
    expect(calls[0]!.signal?.aborted).toBe(true);
    stalled = false;
    await expect(port.participantId()).resolves.toBe(uid);
    // Kept, and no timer is left behind.
    await expect(port.participantId()).resolves.toBe(uid);
    expect(calls).toHaveLength(2);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("passes the caller's signal to the topology and the exact lookup, never to an allocation", async () => {
    const { key, input } = await onboardingInput();
    const { signal } = new AbortController();
    const { ledgerApi, calls } = fakeTransport((call) => {
      if (call.resource.endsWith("/generate-topology")) {
        return {
          partyId: key.partyId,
          publicKeyFingerprint: key.fingerprint,
          topologyTransactions: ["dHg="],
          multiHash: "EiA=",
        };
      }
      return call.requestMethod === "get"
        ? { partyDetails: [] }
        : { partyId: key.partyId };
    });
    const port = createBuiltInPartyPort({ ledgerApi });
    await port.generateTopology({ ...input, signal });
    await port.findParty({ ...input, signal });
    await port.allocate({
      ...input,
      multiHashHex: "1220",
      signatureBase64: "c2ln",
      topologyTransactions: ["dHg="],
      submissionId: "op-1",
    });
    expect(calls.map((call) => call.signal)).toEqual([
      signal,
      signal,
      undefined,
    ]);
  });

  it("generates the topology as a read and allocates as a mutation, granting the user CanActAs", async () => {
    const { key, input } = await onboardingInput();
    const { ledgerApi, calls } = fakeTransport((call) =>
      call.resource.endsWith("/generate-topology")
        ? {
            partyId: key.partyId,
            publicKeyFingerprint: key.fingerprint,
            topologyTransactions: ["dHg="],
            multiHash: "EiA=",
          }
        : { partyId: key.partyId },
    );
    const port = createBuiltInPartyPort({
      ledgerApi,
      userId: " app-user ",
      identityProviderId: "idp-1",
    });
    await expect(port.generateTopology(input)).resolves.toEqual({
      partyId: key.partyId,
      multiHashHex: "1220",
      topologyTransactions: ["dHg="],
    });
    await expect(
      port.allocate({
        ...input,
        multiHashHex: "1220",
        signatureBase64: "c2ln",
        topologyTransactions: ["dHg="],
        submissionId: "op-1",
      }),
    ).resolves.toEqual({ outcome: "created" });
    expect(calls.map((call) => [call.resource, call.semantics])).toEqual([
      ["/v2/parties/external/generate-topology", "read"],
      ["/v2/parties/external/allocate", "mutation"],
    ]);
    expect(calls[1]!.body).toEqual({
      synchronizer: "sync::1220",
      identityProviderId: "idp-1",
      onboardingTransactions: [{ transaction: "dHg=" }],
      multiHashSignatures: [
        {
          format: "SIGNATURE_FORMAT_RAW",
          signature: "c2ln",
          signedBy: key.fingerprint,
          signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
        },
      ],
      userId: "app-user",
    });
  });

  it("sends the same generate-topology body as ever without hosting, and the hosts and threshold with it", async () => {
    const { key, input } = await onboardingInput();
    const [own, second, third] = ["aa", "bb", "cc"].map(
      (byte) => `participant-${byte}::1220${byte.repeat(32)}`,
    ) as [string, string, string];
    const { ledgerApi, calls } = fakeTransport((call) =>
      call.resource.endsWith("/participant-id")
        ? { participantId: own }
        : {
            partyId: key.partyId,
            publicKeyFingerprint: key.fingerprint,
            topologyTransactions: ["dHg="],
            multiHash: "EiA=",
          },
    );
    const port = createBuiltInPartyPort({ ledgerApi });
    const bodyFor = async (hosting?: CantonPartyHosting) => {
      calls.length = 0;
      await port.generateTopology({
        ...input,
        ...(hosting !== undefined ? { hosting } : {}),
      });
      return calls.find((call) => call.requestMethod === "post")!.body;
    };
    const base = {
      synchronizer: "sync::1220",
      partyHint: "alice",
      publicKey: {
        format: "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
        keyData: input.publicKeyDer,
        keySpec: "SIGNING_KEY_SPEC_EC_CURVE25519",
      },
    };
    expect(await bodyFor()).toEqual({
      ...base,
      localParticipantObservationOnly: false,
      confirmationThreshold: 0,
    });
    expect(
      await bodyFor({
        participants: [
          { participantUid: second, permission: "CONFIRMATION" },
          { participantUid: own, permission: "CONFIRMATION" },
          { participantUid: third, permission: "OBSERVATION" },
        ],
        confirmationThreshold: 2,
      }),
    ).toEqual({
      ...base,
      localParticipantObservationOnly: false,
      otherConfirmingParticipantUids: [second],
      observingParticipantUids: [third],
      confirmationThreshold: 2,
    });
    expect(
      await bodyFor({
        participants: [
          { participantUid: own, permission: "OBSERVATION" },
          { participantUid: second, permission: "CONFIRMATION" },
        ],
        confirmationThreshold: 1,
      }),
    ).toMatchObject({
      localParticipantObservationOnly: true,
      otherConfirmingParticipantUids: [second],
      observingParticipantUids: [],
      confirmationThreshold: 1,
    });
    // A list without this participant is refused before the request.
    calls.length = 0;
    await expect(
      port.generateTopology({
        ...input,
        hosting: {
          participants: [
            { participantUid: second, permission: "CONFIRMATION" },
          ],
          confirmationThreshold: 1,
        },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(calls).toEqual([]);
  });

  it("with several hosts, reports created only for a party found hosted here, else pending", async () => {
    const { key, input } = await onboardingInput();
    const participants = ["aa", "bb"].map((byte) => ({
      participantUid: `participant-${byte}::1220${byte.repeat(32)}`,
      permission: "CONFIRMATION" as const,
    }));
    const allocateWith = async (
      hosts: typeof participants,
      details: () => unknown,
    ) => {
      const { ledgerApi, calls } = fakeTransport((call) => {
        if (call.requestMethod === "post") return { partyId: key.partyId };
        // The list a page of parties is read from: empty, so only a noted allocation is in it.
        if (call.resource === "/v2/parties") return { partyDetails: [] };
        return { partyDetails: details() };
      });
      const port = createBuiltInPartyPort({ ledgerApi });
      const result = await port.allocate({
        ...input,
        multiHashHex: "1220",
        signatureBase64: "c2ln",
        topologyTransactions: ["dHg="],
        submissionId: "op-1",
        hosting: { participants: hosts, confirmationThreshold: 1 },
      });
      const asked = calls.map((call) => call.requestMethod);
      const listed = await port.listParties(input);
      return { result, asked, listed: listed.parties.length };
    };
    const hosted = [{ party: key.partyId, isLocal: true }];
    expect(await allocateWith(participants, () => hosted)).toMatchObject({
      result: { outcome: "created" },
      asked: ["post", "get"],
    });
    for (const details of [
      () => [],
      () => [{ party: key.partyId, isLocal: false }],
    ]) {
      expect(await allocateWith(participants, details)).toEqual({
        result: { outcome: "pending" },
        asked: ["post", "get"],
        listed: 0,
      });
    }
    // A failed lookup says nothing about the other hosts: thrown, so the backend answers outcome unknown.
    await expect(
      allocateWith(participants, () => {
        throw new Error("lookup failed");
      }),
    ).rejects.toMatchObject({ name: "CantonLedgerPortError" });
    // One host: created as before, and no lookup.
    expect(
      await allocateWith(participants.slice(0, 1), () => []),
    ).toMatchObject({ result: { outcome: "created" }, asked: ["post"] });
  });

  it("confirms DA's bare ALREADY_EXISTS body (no status) through the lookup, and never trusts it alone", async () => {
    const { input } = await onboardingInput();
    const allocation = {
      ...input,
      multiHashHex: "1220",
      signatureBase64: "c2ln",
      topologyTransactions: ["dHg="],
      submissionId: "op-1",
    };
    const conflict = { code: "PARTY_ALREADY_EXISTS", grpcCodeValue: 6 };
    const withLookup = (details: unknown) =>
      fakeTransport((call) => {
        if (call.requestMethod === "post") throw conflict;
        return { partyDetails: details };
      });
    const found = withLookup([{ party: input.partyId, isLocal: true }]);
    await expect(
      createBuiltInPartyPort({ ledgerApi: found.ledgerApi }).allocate(
        allocation,
      ),
    ).resolves.toEqual({ outcome: "already-existed" });
    // The lookup fills the resource's placeholder; the transport encodes it.
    expect(found.calls[1]).toMatchObject({
      requestMethod: "get",
      resource: "/v2/parties/{party}",
      path: { party: input.partyId },
      semantics: "read",
    });
    for (const details of [[], [{ party: input.partyId, isLocal: false }]]) {
      const fake = withLookup(details);
      await expect(
        createBuiltInPartyPort({ ledgerApi: fake.ledgerApi }).allocate(
          allocation,
        ),
      ).rejects.toMatchObject({
        cantonError: { code: "PARTY_ALREADY_EXISTS" },
        cause: conflict,
      });
    }
    // Another conflict (an overloaded participant) is not looked up.
    const busy = fakeTransport(() => {
      throw { status: 409, cantonError: { code: "SEQUENCER_BACKPRESSURE" } };
    });
    await expect(
      createBuiltInPartyPort({ ledgerApi: busy.ledgerApi }).allocate(
        allocation,
      ),
    ).rejects.toMatchObject({ status: 409 });
    expect(busy.calls).toHaveLength(1);
  });

  it("confirms the participant's 400 INVALID_ARGUMENT for an existing external party through the lookup", async () => {
    const { input } = await onboardingInput();
    const allocation = {
      ...input,
      multiHashHex: "1220",
      signatureBase64: "c2ln",
      topologyTransactions: ["dHg="],
      submissionId: "op-1",
    };
    // What Canton's allocateExternalParty answers for a party that exists: EXTERNAL_PARTY_ALREADY_EXISTS rewritten.
    const rewritten = {
      status: 400,
      cantonError: {
        code: "INVALID_ARGUMENT",
        cause:
          "The submitted request has invalid arguments: EXTERNAL_PARTY_ALREADY_EXISTS(9,0): Party already exists",
        grpcCodeValue: 3,
      },
    };
    const withLookup = (details: unknown) =>
      fakeTransport((call) => {
        if (call.requestMethod === "post") throw rewritten;
        return { partyDetails: details };
      });
    const found = withLookup([{ party: input.partyId, isLocal: true }]);
    await expect(
      createBuiltInPartyPort({ ledgerApi: found.ledgerApi }).allocate(
        allocation,
      ),
    ).resolves.toEqual({ outcome: "already-existed" });
    expect(found.calls.map((call) => call.requestMethod)).toEqual([
      "post",
      "get",
    ]);
    // A party the lookup misses, or one hosted elsewhere: the INVALID_ARGUMENT stands.
    for (const details of [[], [{ party: input.partyId, isLocal: false }]]) {
      const fake = withLookup(details);
      await expect(
        createBuiltInPartyPort({ ledgerApi: fake.ledgerApi }).allocate(
          allocation,
        ),
      ).rejects.toMatchObject({
        status: 400,
        cantonError: { code: "INVALID_ARGUMENT" },
      });
    }
    // Another 400 is not looked up.
    const other = fakeTransport(() => {
      throw { status: 400, cantonError: { code: "INVALID_SIGNATURE" } };
    });
    await expect(
      createBuiltInPartyPort({ ledgerApi: other.ledgerApi }).allocate(
        allocation,
      ),
    ).rejects.toMatchObject({ status: 400 });
    expect(other.calls).toHaveLength(1);
  });

  it("scans GET /v2/parties within its page bound, caches a complete scan, and never an incomplete one", async () => {
    const key = await createEd25519Key();
    let time = 0;
    const pages: Record<string, unknown> = {
      "": {
        partyDetails: [
          { party: `a::${key.fingerprint}`, isLocal: true },
          { party: "other::1220ab", isLocal: true },
        ],
        nextPageToken: "t1",
      },
      t1: {
        partyDetails: [{ party: `b::${key.fingerprint}`, isLocal: false }],
        nextPageToken: "",
      },
    };
    const { ledgerApi, calls } = fakeTransport((call) => {
      const query = call.query as { pageToken?: string };
      return pages[query.pageToken ?? ""];
    });
    const input = {
      publicKeyDer: key.publicKeyDer,
      publicKeyFingerprint: key.fingerprint,
    };
    const port = createBuiltInPartyPort({
      ledgerApi,
      listPageSize: 2,
      listCacheMs: 1_000,
      identityProviderId: "idp-1",
      now: () => time,
    });
    const complete = {
      parties: [
        { partyId: `a::${key.fingerprint}`, hostedHere: true },
        { partyId: `b::${key.fingerprint}`, hostedHere: false },
      ],
      complete: true,
    };
    await expect(port.listParties(input)).resolves.toEqual(complete);
    expect(calls.map((call) => call.query)).toEqual([
      { pageSize: 2, "identity-provider-id": "idp-1" },
      { pageSize: 2, pageToken: "t1", "identity-provider-id": "idp-1" },
    ]);
    expect(calls.every((call) => call.semantics === "read")).toBe(true);
    // Cached for listCacheMs, then scanned again.
    await expect(port.listParties(input)).resolves.toEqual(complete);
    expect(calls).toHaveLength(2);
    time += 1_000;
    await port.listParties(input);
    expect(calls).toHaveLength(4);

    // One page allowed: incomplete, and asked again on the next call.
    const bounded = fakeTransport((call) => {
      const query = call.query as { pageToken?: string };
      return pages[query.pageToken ?? ""];
    });
    const short = createBuiltInPartyPort({
      ledgerApi: bounded.ledgerApi,
      listPageSize: 2,
      listMaxPages: 1,
      now: () => time,
    });
    await expect(short.listParties(input)).resolves.toEqual({
      parties: [{ partyId: `a::${key.fingerprint}`, hostedHere: true }],
      complete: false,
    });
    await short.listParties(input);
    expect(bounded.calls).toHaveLength(2);
  });

  it("stops a stalled scan at its deadline (aborting the page), and a caller's signal stops only its own wait", async () => {
    const key = await createEd25519Key();
    const input = {
      publicKeyDer: key.publicKeyDer,
      publicKeyFingerprint: key.fingerprint,
    };
    const stalled = fakeTransport(
      (call) =>
        new Promise((_resolve, reject) => {
          call.signal?.addEventListener("abort", () =>
            reject(new DOMException("aborted", "AbortError")),
          );
        }),
    );
    const port = createBuiltInPartyPort({
      ledgerApi: stalled.ledgerApi,
      listTimeoutMs: 100,
    });
    await expect(port.listParties(input)).resolves.toEqual({
      parties: [],
      complete: false,
    });
    expect(stalled.calls[0]!.signal?.aborted).toBe(true);

    const controller = new AbortController();
    const waiting = port.listParties({ ...input, signal: controller.signal });
    controller.abort();
    await expect(waiting).rejects.toMatchObject({ code: "TRANSPORT_FAILED" });
  });

  it("refuses a caller's wait at once when its signal aborts while the scan is starting", async () => {
    const key = await createEd25519Key();
    const controller = new AbortController();
    const stalled = fakeTransport(
      (call) =>
        new Promise((_resolve, reject) => {
          // The transport aborts the caller's signal synchronously, before listParties attaches its listener.
          controller.abort();
          call.signal?.addEventListener("abort", () =>
            reject(new DOMException("aborted", "AbortError")),
          );
        }),
    );
    const port = createBuiltInPartyPort({
      ledgerApi: stalled.ledgerApi,
      listTimeoutMs: 60_000,
    });
    const started = performance.now();
    await expect(
      port.listParties({
        publicKeyDer: key.publicKeyDer,
        publicKeyFingerprint: key.fingerprint,
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ code: "TRANSPORT_FAILED" });
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  it("refuses out-of-range directory bounds", () => {
    const { ledgerApi } = fakeTransport(() => ({}));
    for (const [name, value] of [
      ["listPageSize", 0],
      ["listMaxPages", 1_001],
      ["listTimeoutMs", 99],
      ["listCacheMs", -1],
    ] as const) {
      expect(() =>
        createBuiltInPartyPort({ ledgerApi, [name]: value }),
      ).toThrowError(new RegExp(`^${name} must be an integer`, "u"));
    }
  });
});
