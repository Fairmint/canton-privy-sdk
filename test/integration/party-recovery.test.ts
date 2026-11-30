/** Party onboarding with recovery: the backend's `findParty`, both onboarding entries, the hint helpers and the node-sdk port. */
import { describe, expect, it, vi } from "vitest";

import {
  CantonProviderError,
  deriveCantonPrivyStableId,
  type Cip103Account,
  type CantonPrivyTransport,
} from "../../src/index.js";
import {
  buildExternalPartyId,
  fingerprintEd25519PublicKey,
  isCantonProtocolError,
  normalizeEd25519PublicKeyForCanton,
  readPartyNamespace,
} from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyFetchTransport,
  onboardCantonPrivyParty as onboardUserSignedParty,
} from "../../src/browser.js";
import {
  type CantonPrivyOperation,
  type CantonPrivyPartyAllocatedEvent,
  type CantonPartyPort,
} from "../../src/server.js";
import { onboardCantonPrivyParty as onboardManagedParty } from "../../src/server/managed/onboarding.js";
import {
  createNodeSdkPartyPort,
  type CantonPrivyNodeSdkLedgerClient,
} from "../../src/node-sdk.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  allowAllPolicy,
  createAuthorizationKey,
  createEd25519Key,
  createManagedAdapter,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  managedWallet,
  type TestKey,
  privyCantonWallet,
  signRawHashWith,
  backendFor,
  decide,
  NETWORK_ID,
} from "../support/index.js";
import { bytesToBase64 } from "../../src/core/encoding.js";
import { deriveCantonPrivyPartyId } from "../../src/core/party.js";

function envelope(op: string, account: Cip103Account, params: unknown) {
  return { protocol: "canton-privy-rpc", version: 1, op, account, params };
}

function accountOf(key: TestKey): Cip103Account {
  return { partyId: key.partyId, publicKeyDer: key.publicKeyDer };
}

async function backendWith(
  options: {
    readonly partyLedger?: ReturnType<typeof createTestPartyLedger> | null;
    readonly onAllocated?: (
      event: CantonPrivyPartyAllocatedEvent<string>,
    ) => void | Promise<void>;
    readonly resolveAccount?: (
      auth: string,
      claimed: Cip103Account,
      op: CantonPrivyOperation,
    ) => Promise<Cip103Account | null>;
    readonly authorizeParty?: () => boolean;
  } = {},
) {
  const partyLedger =
    options.partyLedger === undefined
      ? createTestPartyLedger()
      : options.partyLedger;
  const backend = await backendFor<string>({
    networkId: NETWORK_ID,
    audience: AUDIENCE,
    secret: SECRET,
    ledger: createTestLedger(),
    synchronizerId: SYNCHRONIZER,
    ...(partyLedger ? { parties: partyLedger } : {}),
    policy: {
      writes: () => true,
      account: options.resolveAccount ?? (async (_auth, claimed) => claimed),
      commands: decide(() => true),
      party: {
        allow: options.authorizeParty ?? (() => true),
        ...(options.onAllocated ? { onAllocated: options.onAllocated } : {}),
      },
    },
  });
  return { backend, partyLedger };
}

type Backend = Awaited<ReturnType<typeof backendWith>>["backend"];

function findPartyCall(backend: Backend, key: TestKey, partyHint = "alice") {
  return backend.handle(
    envelope("findParty", accountOf(key), { partyHint }),
    "session",
  );
}

/** Prepares, signs and allocates `key`'s party directly through the backend. */
async function allocateDirectly(backend: Backend, key: TestKey) {
  const prepared = (
    await backend.handle(
      envelope("prepareParty", accountOf(key), {
        requestId: "party-1",
        partyHint: "alice",
      }),
      "session",
    )
  ).body as {
    result: {
      operationId: string;
      requestId: string;
      bindingToken: string;
      payloadHex: string;
    };
  };
  return backend.handle(
    envelope("allocateParty", accountOf(key), {
      operationId: prepared.result.operationId,
      requestId: prepared.result.requestId,
      bindingToken: prepared.result.bindingToken,
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(prepared.result.payloadHex)),
      ),
    }),
    "session",
  );
}

describe("backend findParty", () => {
  it("finds the exact party, calls onAllocated as recovered, and asks resolveAccount with op findParty", async () => {
    const key = await createEd25519Key();
    const onAllocated = vi.fn();
    const resolveAccount = vi.fn(
      async (
        _auth: string,
        claimed: Cip103Account,
        _op: CantonPrivyOperation,
      ) => claimed,
    );
    const { backend, partyLedger } = await backendWith({
      partyLedger: createTestPartyLedger({
        existing: [key.partyId],
      }),
      onAllocated,
      resolveAccount,
    });
    await expect(findPartyCall(backend, key)).resolves.toEqual({
      status: 200,
      body: { result: { partyId: key.partyId, exists: true } },
    });
    expect(partyLedger?.findPartyMock).toHaveBeenCalledWith({
      partyId: key.partyId,
      publicKeyDer: normalizeEd25519PublicKeyForCanton(key.publicKeyDer),
      publicKeyFingerprint: key.fingerprint,
    });
    expect(onAllocated).toHaveBeenCalledWith({
      caller: "session",
      account: {
        partyId: key.partyId,
        publicKeyDer: normalizeEd25519PublicKeyForCanton(key.publicKeyDer),
      },
      partyId: key.partyId,
      partyHint: "alice",
      outcome: "recovered",
      recovered: true,
    });
    expect(resolveAccount.mock.calls[0]?.[2]).toEqual("findParty");
    // A lookup creates nothing.
    expect(partyLedger?.generateTopology).not.toHaveBeenCalled();
  });

  it("answers exists:false without the hook for a party the participant does not have", async () => {
    const key = await createEd25519Key();
    const onAllocated = vi.fn();
    const { backend } = await backendWith({ onAllocated });
    await expect(findPartyCall(backend, key)).resolves.toEqual({
      status: 200,
      body: { result: { partyId: key.partyId, exists: false } },
    });
    expect(onAllocated).not.toHaveBeenCalled();
  });

  it("refuses a party this participant does not host, a key mismatch and another hint", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key("bob");
    const { backend } = await backendWith({
      partyLedger: createTestPartyLedger({
        existing: [key.partyId],
        hostedHere: false,
      }),
    });
    await expect(findPartyCall(backend, key)).resolves.toMatchObject({
      status: 400,
      body: {
        error: {
          code: -32000,
          message: "The party exists but is not hosted on this participant.",
          data: { category: "not-allowed", submitted: false },
        },
      },
    });
    await expect(
      backend.handle(
        envelope(
          "findParty",
          { partyId: key.partyId, publicKeyDer: other.publicKeyDer },
          { partyHint: "alice" },
        ),
        "session",
      ),
    ).resolves.toMatchObject({
      status: 401,
      body: { error: { code: 4100, data: { submitted: false } } },
    });
    for (const partyHint of ["bob", "alice::x", 7]) {
      await expect(
        backend.handle(
          envelope("findParty", accountOf(key), { partyHint }),
          "session",
        ),
      ).resolves.toMatchObject({
        body: { error: { code: -32602, data: { submitted: false } } },
      });
    }
  });

  it("is -32601 without onboarding", async () => {
    const key = await createEd25519Key();
    const { backend } = await backendWith({ partyLedger: null });
    await expect(findPartyCall(backend, key)).resolves.toMatchObject({
      status: 404,
      body: { error: { code: -32601 } },
    });
  });

  it("refuses a party port without findParty or listParties at construction", async () => {
    for (const missing of ["findParty", "listParties"] as const) {
      const partyLedger: Record<string, unknown> = {
        ...createTestPartyLedger(),
      };
      delete partyLedger[missing];
      await expect(
        backendFor<string>({
          networkId: NETWORK_ID,
          audience: AUDIENCE,
          secret: SECRET,
          ledger: createTestLedger(),
          synchronizerId: SYNCHRONIZER,
          parties: partyLedger as unknown as CantonPartyPort,
          policy: {
            writes: () => true,
            account: async (_auth, claimed) => claimed,
            party: {
              allow: () => true,
            },
          },
        }),
        missing,
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringMatching(
          /parties must implement CantonPartyPort/u,
        ),
      });
    }
  });

  it("classifies a failed lookup, not submitted", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger();
    partyLedger.findPartyMock.mockRejectedValueOnce({ status: 503 });
    const { backend } = await backendWith({ partyLedger });
    await expect(findPartyCall(backend, key)).resolves.toMatchObject({
      status: 500,
      body: {
        error: {
          code: -32603,
          data: { category: "unavailable", status: 503, submitted: false },
        },
      },
    });
    partyLedger.findPartyMock.mockRejectedValueOnce({ status: 429 });
    await expect(findPartyCall(backend, key)).resolves.toMatchObject({
      status: 429,
      body: { error: { code: -32005, data: { submitted: false } } },
    });
  });

  it("calls onAllocated after an allocation, created and already-existed, and reports a failing hook with the party", async () => {
    const key = await createEd25519Key();
    const onAllocated = vi.fn();
    const { backend } = await backendWith({ onAllocated });
    await expect(allocateDirectly(backend, key)).resolves.toMatchObject({
      status: 200,
      body: { result: { outcome: "created" } },
    });
    await expect(allocateDirectly(backend, key)).resolves.toMatchObject({
      body: { result: { outcome: "already-existed" } },
    });
    expect(onAllocated.mock.calls.map(([event]) => event)).toEqual([
      expect.objectContaining({
        caller: "session",
        partyId: key.partyId,
        partyHint: "alice",
        outcome: "created",
        recovered: false,
      }),
      expect.objectContaining({ outcome: "already-existed", recovered: false }),
    ]);

    const failing = await backendWith({
      onAllocated: () => {
        throw new Error("database down");
      },
    });
    await expect(allocateDirectly(failing.backend, key)).resolves.toMatchObject(
      {
        status: 500,
        body: {
          error: {
            code: -32603,
            message:
              "The party was allocated but the app could not record it; onboard again to recover it.",
            data: { partyId: key.partyId, submitted: true },
          },
        },
      },
    );
    expect(failing.partyLedger?.parties.has(key.partyId)).toBe(true);
  });
});

describe("onboarding with recovery", () => {
  async function userSignedSetup(
    options: {
      readonly partyLedger?: ReturnType<typeof createTestPartyLedger>;
      readonly client?: (inner: CantonPrivyTransport) => CantonPrivyTransport;
    } = {},
  ) {
    const key = await createEd25519Key();
    const partyLedger = options.partyLedger ?? createTestPartyLedger();
    const { backend } = await backendWith({ partyLedger });
    const ops: string[] = [];
    const sent: Record<string, unknown>[] = [];
    const inner = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: async (_url, init) => {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        ops.push(String(body["op"]));
        sent.push(body);
        const response = await backend.handle(body, "session");
        return new Response(JSON.stringify(response.body), {
          status: response.status,
        });
      },
    });
    const signRawHash = signRawHashWith(key);
    const appConfirm = vi.fn(async () => true);
    const wallet = {
      kind: "user" as const,
      privyWallet: privyCantonWallet(key),
      signRawHash,
      appConfirm,
    };
    const backendClient = options.client ? options.client(inner) : inner;
    const onboard = (
      input: {
        readonly requestId?: string;
        readonly partyHint?: string;
        readonly signal?: AbortSignal;
      } = {},
    ) =>
      onboardUserSignedParty({
        wallet,
        audience: AUDIENCE,
        transport: backendClient,
        ...input,
      });
    return {
      key,
      partyLedger,
      ops,
      sent,
      signRawHash,
      appConfirm,
      onboard,
    };
  }

  it("user: recovers an existing party without approving or signing anything", async () => {
    const setup = await userSignedSetup();
    setup.partyLedger.parties.add(setup.key.partyId);
    await expect(setup.onboard({ partyHint: "alice" })).resolves.toEqual({
      walletKind: "user",
      partyId: setup.key.partyId,
      publicKeyDer: normalizeEd25519PublicKeyForCanton(setup.key.publicKeyDer),
      outcome: "recovered",
      recovered: true,
    });
    expect(setup.ops).toEqual(["findParty"]);
    expect(setup.signRawHash).not.toHaveBeenCalled();
    expect(setup.appConfirm).not.toHaveBeenCalled();
  });

  it("user: creates an absent party, then recovers it on the next run", async () => {
    const setup = await userSignedSetup();
    const created = await setup.onboard({ partyHint: "alice" });
    expect(created).toMatchObject({
      outcome: "created",
      recovered: false,
      receipt: { partyId: setup.key.partyId, outcome: "created" },
    });
    expect(setup.ops).toEqual(["findParty", "prepareParty", "allocateParty"]);
    expect(setup.appConfirm).toHaveBeenCalledTimes(1);
    await expect(setup.onboard({ partyHint: "alice" })).resolves.toMatchObject({
      outcome: "recovered",
      recovered: true,
    });
    expect(setup.signRawHash).toHaveBeenCalledTimes(1);
  });

  it("never creates after a failed lookup: -32601 from findParty, a ledger failure or a transport failure", async () => {
    // A backend answering findParty with -32601 is a failed lookup, not "no lookup": nothing is prepared or signed.
    const noLookup = await userSignedSetup({
      client: (inner) => ({
        call: async (op, account, params, options) => {
          if (op === "findParty") {
            throw new CantonProviderError(-32601, "Unknown operation.");
          }
          return inner.call(op, account, params, options);
        },
      }),
    });
    await expect(
      noLookup.onboard({ partyHint: "alice" }),
    ).rejects.toMatchObject({
      name: "CantonPrivyError",
      code: "BACKEND_REFUSED",
      rpcCode: -32601,
      outcome: "not-submitted",
      safeContext: { submitted: false },
    });
    expect(noLookup.ops).toEqual([]);
    expect(noLookup.appConfirm).not.toHaveBeenCalled();
    expect(noLookup.signRawHash).not.toHaveBeenCalled();
    expect(noLookup.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(noLookup.partyLedger.allocate).not.toHaveBeenCalled();

    const failing = await userSignedSetup();
    failing.partyLedger.findPartyMock.mockRejectedValueOnce({ status: 503 });
    await expect(failing.onboard({ partyHint: "alice" })).rejects.toMatchObject(
      {
        code: "BACKEND_REFUSED",
        rpcCode: -32603,
        category: "unavailable",
        outcome: "not-submitted",
        safeContext: { submitted: false },
      },
    );
    expect(failing.ops).toEqual(["findParty"]);

    // A transport failure of the lookup is marked not submitted, and creates nothing either.
    const unreachable = await userSignedSetup({
      client: (inner) => ({
        call: async (op, account, params, options) => {
          if (op === "findParty") {
            throw new CantonProviderError(-32603, "unreachable", {
              transport: "network",
            });
          }
          return inner.call(op, account, params, options);
        },
      }),
    });
    await expect(
      unreachable.onboard({ partyHint: "alice" }),
    ).rejects.toMatchObject({
      code: "BACKEND_REFUSED",
      rpcCode: -32603,
      outcome: "not-submitted",
      safeContext: { transport: "network", submitted: false },
    });
    expect(unreachable.ops).toEqual([]);
    expect(unreachable.signRawHash).not.toHaveBeenCalled();
  });

  it("creates a short default hint with a stable request ID when they are omitted", async () => {
    const setup = await userSignedSetup({
      partyLedger: createTestPartyLedger(),
    });
    // The first run's allocation answer is lost: the second run must send the same request.
    const hint = "wallet";
    const partyId = deriveCantonPrivyPartyId(setup.key.publicKeyDer, hint);
    const first = await setup.onboard();
    expect(first).toMatchObject({ partyId, outcome: "created" });
    setup.partyLedger.parties.clear();
    await setup.onboard();
    const prepares = setup.sent.filter((body) => body["op"] === "prepareParty");
    expect(prepares.map((body) => body["params"])).toEqual([
      {
        requestId: deriveCantonPrivyStableId("party", [AUDIENCE, partyId]),
        partyHint: hint,
      },
      {
        requestId: deriveCantonPrivyStableId("party", [AUDIENCE, partyId]),
        partyHint: hint,
      },
    ]);
  });

  it("aborts before the lookup with SIGNING_ABORTED", async () => {
    const setup = await userSignedSetup();
    const controller = new AbortController();
    controller.abort();
    await expect(
      setup.onboard({ signal: controller.signal }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(setup.ops).toEqual([]);
  });

  it("rejects as cancelled when the signal aborts while the lookup is pending, even if the party exists", async () => {
    let answer: ((value: unknown) => void) | undefined;
    const setup = await userSignedSetup({
      client: (inner) => ({
        call: (op, account, params, options) =>
          op === "findParty"
            ? new Promise((resolve) => {
                answer = resolve;
              })
            : inner.call(op, account, params, options),
      }),
    });
    setup.partyLedger.parties.add(setup.key.partyId);
    const controller = new AbortController();
    const pending = setup.onboard({
      partyHint: "alice",
      signal: controller.signal,
    });
    await vi.waitFor(() => {
      expect(answer).toBeDefined();
    });
    controller.abort();
    answer?.({ partyId: setup.key.partyId, exists: true });
    await expect(pending).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(setup.ops).toEqual([]);
    expect(setup.signRawHash).not.toHaveBeenCalled();
    expect(setup.appConfirm).not.toHaveBeenCalled();
  });

  it("rejects as cancelled when the signal aborts and the pending lookup then rejects", async () => {
    let fail: ((reason: unknown) => void) | undefined;
    const setup = await userSignedSetup({
      client: (inner) => ({
        call: (op, account, params, options) =>
          op === "findParty"
            ? new Promise((_resolve, reject) => {
                fail = reject;
              })
            : inner.call(op, account, params, options),
      }),
    });
    const controller = new AbortController();
    const pending = setup.onboard({
      partyHint: "alice",
      signal: controller.signal,
    });
    await vi.waitFor(() => {
      expect(fail).toBeDefined();
    });
    controller.abort();
    fail?.(new TypeError("fetch failed"));
    await expect(pending).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(setup.ops).toEqual([]);
  });

  it("trims the hint exactly as deriveCantonPrivyPartyId does, and refuses the hints it refuses", async () => {
    const setup = await userSignedSetup();
    const derived = deriveCantonPrivyPartyId(setup.key.publicKeyDer, " alice ");
    expect(derived).toBe(setup.key.partyId);
    await expect(
      setup.onboard({ partyHint: " alice " }),
    ).resolves.toMatchObject({ partyId: derived, outcome: "created" });
    for (const hint of ["a\nb", "a\rb", "x".repeat(257), "   "]) {
      let thrown: unknown;
      try {
        deriveCantonPrivyPartyId(setup.key.publicKeyDer, hint);
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        phase: "input",
        message: "partyHint is invalid.",
      });
      await expect(setup.onboard({ partyHint: hint })).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        phase: "input",
        message: "partyHint is invalid.",
      });
    }
  });

  it("server: recovers without the policy or Privy signing, and creates an absent party", async () => {
    const key = await createEd25519Key();
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: true,
    });
    const policy = allowAllPolicy();
    const partyLedger = createTestPartyLedger();
    const { backend } = await backendWith({ partyLedger });
    const onboard = () =>
      onboardManagedParty({
        wallet: managedWallet(authorizationKey, adapter, { policy }),
        allowCreate: false,
        audience: AUDIENCE,
        backend,
        auth: "session",
        partyHint: "treasury",
      });
    const hint = "treasury";
    await expect(onboard()).resolves.toMatchObject({
      walletKind: "server",
      partyId: `${hint}::${key.fingerprint}`,
      outcome: "created",
      recovered: false,
    });
    expect(policy.authorize).toHaveBeenCalledTimes(1);
    expect(adapter.rawSign).toHaveBeenCalledTimes(1);
    await expect(onboard()).resolves.toEqual({
      walletKind: "server",
      partyId: `${hint}::${key.fingerprint}`,
      publicKeyDer: normalizeEd25519PublicKeyForCanton(key.publicKeyDer),
      outcome: "recovered",
      recovered: true,
    });
    expect(policy.authorize).toHaveBeenCalledTimes(1);
    expect(adapter.rawSign).toHaveBeenCalledTimes(1);
  });

  it("server: requires partyHint, before any Privy, policy or ledger call", async () => {
    const key = await createEd25519Key();
    const authorizationKey = await createAuthorizationKey();
    for (const existing of [false, true]) {
      const adapter = createManagedAdapter(key, authorizationKey, { existing });
      const policy = allowAllPolicy();
      const partyLedger = createTestPartyLedger();
      const { backend } = await backendWith({ partyLedger });
      for (const [partyHint, message] of [
        [undefined, /partyHint is required/u],
        ["", /partyHint is invalid/u],
        ["   ", /partyHint is invalid/u],
        ["a::b", /separator/u],
        // The party ID's other rules, checked without the key, so before any wallet is looked up or created.
        ["trésor", /may hold only ASCII letters/u],
        ["acme:", /end with ":"/u],
        ["x".repeat(186), /partyHint is too long/u],
      ] as const) {
        for (const allowCreate of [true, false]) {
          await expect(
            onboardManagedParty({
              wallet: managedWallet(authorizationKey, adapter, { policy }),
              allowCreate,
              audience: AUDIENCE,
              backend,
              auth: "session",
              ...(partyHint !== undefined ? { partyHint } : {}),
            } as Parameters<typeof onboardManagedParty>[0]),
            String(partyHint),
          ).rejects.toMatchObject({
            code: "INVALID_SIGNING_REQUEST",
            phase: "input",
            message: expect.stringMatching(message),
          });
        }
      }
      expect(adapter.findWalletByExternalId).not.toHaveBeenCalled();
      expect(adapter.createWallet).not.toHaveBeenCalled();
      expect(adapter.rawSign).not.toHaveBeenCalled();
      expect(policy.authorize).not.toHaveBeenCalled();
      expect(partyLedger.findPartyMock).not.toHaveBeenCalled();
      expect(partyLedger.listPartiesMock).not.toHaveBeenCalled();
      expect(partyLedger.generateTopology).not.toHaveBeenCalled();
      expect(partyLedger.allocate).not.toHaveBeenCalled();
    }
  });
  it("server: refuses a hint, before any Privy call, exactly as canton-protocol's buildExternalPartyId refuses it, with its refusal as the cause", async () => {
    const key = await createEd25519Key();
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey);
    const policy = allowAllPolicy();
    const { backend } = await backendWith({
      partyLedger: createTestPartyLedger(),
    });
    let refused = 0;
    for (const partyHint of [
      "acme:",
      "trésor",
      "x".repeat(186),
      ` ${"x".repeat(186)} `,
      "x".repeat(256),
      "a:",
      "tab\there",
      "zero\u0000width",
    ]) {
      let expected: unknown;
      try {
        buildExternalPartyId(partyHint, key.fingerprint);
      } catch (error) {
        expected = error;
      }
      expect(
        isCantonProtocolError(expected, "INVALID_INPUT"),
        JSON.stringify(partyHint),
      ).toBe(true);
      const result = await onboardManagedParty({
        wallet: managedWallet(authorizationKey, adapter, { policy }),
        allowCreate: true,
        audience: AUDIENCE,
        backend,
        auth: "session",
        partyHint,
      }).then(
        () => undefined,
        (error: unknown) => error,
      );
      expect(result, JSON.stringify(partyHint)).toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        phase: "input",
        message: (expected as Error).message,
      });
      const cause = (result as Error).cause;
      expect(isCantonProtocolError(cause, "INVALID_INPUT")).toBe(true);
      expect((cause as Error).message).toBe((expected as Error).message);
      refused += 1;
    }
    expect(refused).toBe(8);
    expect(adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(adapter.createWallet).not.toHaveBeenCalled();
    // The hints it accepts reach the wallet lookup: the placeholder key refuses nothing the real one would accept.
    for (const partyHint of [
      "x".repeat(185),
      ` ${"x".repeat(185)} `,
      "a:b",
      "with space",
    ]) {
      expect(() =>
        buildExternalPartyId(partyHint, key.fingerprint),
      ).not.toThrow();
      await expect(
        onboardManagedParty({
          wallet: managedWallet(authorizationKey, adapter, { policy }),
          allowCreate: true,
          audience: AUDIENCE,
          backend,
          auth: "session",
          partyHint,
        }),
        partyHint,
      ).resolves.toMatchObject({
        partyId: `${partyHint.trim()}::${key.fingerprint}`,
      });
    }
    expect(adapter.findWalletByExternalId).toHaveBeenCalled();
  });
});

describe("party hint helpers", () => {
  it("derives the party ID of a key and a required hint", async () => {
    const key = await createEd25519Key();
    const partyId = deriveCantonPrivyPartyId(key.publicKeyDer, "alice");
    expect(partyId).toBe(`alice::${key.fingerprint}`);
    expect(readPartyNamespace(partyId)).toBe(
      fingerprintEd25519PublicKey(key.publicKeyDer),
    );
    // DER or raw, the same key gives the same ID.
    expect(
      deriveCantonPrivyPartyId(
        normalizeEd25519PublicKeyForCanton(key.publicKeyDer),
        "alice",
      ),
    ).toBe(partyId);
    // No default hint: a party ID is not derivable from the key alone.
    for (const missing of [undefined, "", "  "]) {
      expect(() =>
        deriveCantonPrivyPartyId(key.publicKeyDer, missing as never),
      ).toThrow(/partyHint is invalid/u);
    }
    expect(deriveCantonPrivyPartyId(key.publicKeyDer, "alice")).toBe(
      key.partyId,
    );
    expect(() => deriveCantonPrivyPartyId(key.publicKeyDer, "a::b")).toThrow(
      /separator/u,
    );
    expect(deriveCantonPrivyPartyId(key.publicKeyDer, " alice\t")).toBe(
      key.partyId,
    );
    // Canton's hint limit: 185 characters, so the party ID fits in 255.
    expect(
      deriveCantonPrivyPartyId(key.publicKeyDer, "a".repeat(185)),
    ).toHaveLength(255);
    expect(() =>
      deriveCantonPrivyPartyId(key.publicKeyDer, "a".repeat(186)),
    ).toThrowError(
      expect.objectContaining({
        code: "INVALID_SIGNING_REQUEST",
        message: "partyHint is too long: at most 185 characters",
      }),
    );
  });
});

describe("createNodeSdkPartyPort", () => {
  function fakeClient(
    answers: {
      readonly post?: (url: string, body: unknown) => unknown;
      readonly get?: (url: string) => unknown;
    } = {},
  ) {
    const posts: { url: string; body: unknown; options: unknown }[] = [];
    const gets: string[] = [];
    const client: CantonPrivyNodeSdkLedgerClient = {
      getApiUrl: () => "https://participant.example",
      makeGetRequest: async <T>(url: string) => {
        gets.push(url);
        return (answers.get?.(url) ?? {}) as T;
      },
      makePostRequest: async <T, Body = unknown>(
        url: string,
        body: Body,
        _config?: unknown,
        options?: unknown,
      ) => {
        posts.push({ url, body, options });
        return (answers.post?.(url, body) ?? {}) as T;
      },
    };
    return { client, posts, gets };
  }

  async function partyInput() {
    const key = await createEd25519Key();
    return {
      key,
      partyId: key.partyId,
      partyHint: "alice",
      publicKeyDer: normalizeEd25519PublicKeyForCanton(key.publicKeyDer),
      publicKeyFingerprint: key.fingerprint,
      synchronizerId: "sync::1220",
    };
  }

  it("generates the topology for the DER key as a read, and returns the multi-hash as hex", async () => {
    const input = await partyInput();
    const { client, posts } = fakeClient({
      post: () => ({
        partyId: input.partyId,
        publicKeyFingerprint: input.publicKeyFingerprint,
        topologyTransactions: ["dHgx", "dHgy"],
        multiHash: bytesToBase64(new Uint8Array([0x12, 0x20, 0xab])),
      }),
    });
    const ledger = createNodeSdkPartyPort({ ledgerClient: client });
    await expect(ledger.generateTopology(input)).resolves.toEqual({
      partyId: input.partyId,
      multiHashHex: "1220ab",
      topologyTransactions: ["dHgx", "dHgy"],
    });
    expect(posts[0]).toEqual({
      url: "https://participant.example/v2/parties/external/generate-topology",
      body: {
        synchronizer: "sync::1220",
        partyHint: "alice",
        publicKey: {
          format: "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
          keyData: input.publicKeyDer,
          keySpec: "SIGNING_KEY_SPEC_EC_CURVE25519",
        },
        localParticipantObservationOnly: false,
        confirmationThreshold: 0,
      },
      options: { requestSemantics: "read" },
    });
  });

  it("accepts a matching topology that leaves out the redundant fingerprint", async () => {
    const input = await partyInput();
    const { client } = fakeClient({
      post: () => ({
        partyId: input.partyId,
        topologyTransactions: ["dHg="],
        multiHash: "EiA=",
      }),
    });
    await expect(
      createNodeSdkPartyPort({ ledgerClient: client }).generateTopology(input),
    ).resolves.toMatchObject({ partyId: input.partyId });
  });

  it("refuses a topology for another party or key", async () => {
    const input = await partyInput();
    for (const answer of [
      { partyId: `mallory::${input.publicKeyFingerprint}` },
      { publicKeyFingerprint: "1220ff" },
    ]) {
      const { client } = fakeClient({
        post: () => ({
          partyId: input.partyId,
          publicKeyFingerprint: input.publicKeyFingerprint,
          topologyTransactions: ["dHg="],
          multiHash: "EiA=",
          ...answer,
        }),
      });
      await expect(
        createNodeSdkPartyPort({ ledgerClient: client }).generateTopology(
          input,
        ),
      ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
    }
  });

  it("reads the participant id once, asks again after a failure and refuses another shape", async () => {
    const uid = `participant1::1220${"ab".repeat(32)}`;
    let answer: () => unknown = () => {
      throw new Error("participant unavailable");
    };
    const { client, gets } = fakeClient({ get: () => answer() });
    const ledger = createNodeSdkPartyPort({ ledgerClient: client });
    await expect(ledger.participantId()).rejects.toThrow(
      "participant unavailable",
    );
    answer = () => ({ participantId: uid });
    await expect(ledger.participantId()).resolves.toBe(uid);
    await expect(ledger.participantId()).resolves.toBe(uid);
    expect(gets).toEqual([
      "https://participant.example/v2/parties/participant-id",
      "https://participant.example/v2/parties/participant-id",
    ]);
    for (const participantId of [
      `PAR::${uid}`,
      "participant1",
      uid.toUpperCase(),
      `${uid}0`,
      42,
      undefined,
    ]) {
      const bad = fakeClient({ get: () => ({ participantId }) });
      await expect(
        createNodeSdkPartyPort({ ledgerClient: bad.client }).participantId(),
        String(participantId),
      ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
    }
  });

  it("allocates with the signed multi-hash as a mutation, and checks the party", async () => {
    const input = await partyInput();
    const allocation = {
      ...input,
      multiHashHex: "1220ab",
      signatureBase64: "c2ln",
      topologyTransactions: ["dHgx", "dHgy"],
      submissionId: "op-1",
    };
    const { client, posts } = fakeClient({
      post: () => ({ partyId: input.partyId }),
    });
    await expect(
      createNodeSdkPartyPort({
        ledgerClient: client,
        identityProviderId: "idp",
      }).allocate(allocation),
    ).resolves.toEqual({ outcome: "created" });
    expect(posts[0]).toEqual({
      url: "https://participant.example/v2/parties/external/allocate",
      body: {
        synchronizer: "sync::1220",
        identityProviderId: "idp",
        onboardingTransactions: [
          { transaction: "dHgx" },
          { transaction: "dHgy" },
        ],
        multiHashSignatures: [
          {
            format: "SIGNATURE_FORMAT_RAW",
            signature: "c2ln",
            signedBy: input.publicKeyFingerprint,
            signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
          },
        ],
      },
      options: undefined,
    });
    // Without userId the body carries none (Canton then grants no rights); with one, it names that user.
    expect(posts[0]?.body).not.toHaveProperty("userId");
    const granted = fakeClient({ post: () => ({ partyId: input.partyId }) });
    await createNodeSdkPartyPort({
      ledgerClient: granted.client,
      userId: "app-user",
    }).allocate(allocation);
    expect(granted.posts[0]?.body).toMatchObject({ userId: "app-user" });
    const blank = fakeClient({ post: () => ({ partyId: input.partyId }) });
    await createNodeSdkPartyPort({
      ledgerClient: blank.client,
      userId: "",
    }).allocate(allocation);
    expect(blank.posts[0]?.body).not.toHaveProperty("userId");
    // Trimmed like the transaction port's userId, so the grant names the user that later prepares and executes.
    const padded = fakeClient({ post: () => ({ partyId: input.partyId }) });
    await createNodeSdkPartyPort({
      ledgerClient: padded.client,
      userId: "  app-user \t",
    }).allocate(allocation);
    expect(padded.posts[0]?.body).toMatchObject({ userId: "app-user" });
    expect(() =>
      createNodeSdkPartyPort({
        ledgerClient: granted.client,
        userId: "app\nuser",
      }),
    ).toThrowError(/userId is invalid/u);
    expect(() =>
      createNodeSdkPartyPort({
        ledgerClient: granted.client,
        userId: 7 as unknown as string,
      }),
    ).toThrowError(/userId must be a string/u);
    const other = fakeClient({ post: () => ({ partyId: "mallory::1220" }) });
    await expect(
      createNodeSdkPartyPort({ ledgerClient: other.client }).allocate(
        allocation,
      ),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
  });

  it("confirms a 409 ALREADY_EXISTS with the lookup: hosted is already-existed, not hosted or not found rethrows", async () => {
    const input = await partyInput();
    const allocation = {
      ...input,
      multiHashHex: "1220ab",
      signatureBase64: "c2ln",
      topologyTransactions: ["dHg="],
      submissionId: "op-1",
    };
    const conflict = Object.assign(new Error("conflict"), {
      status: 409,
      context: { code: "ALREADY_EXISTS" },
    });
    const throwing = (lookup: unknown) => {
      const fake = fakeClient({ get: () => lookup });
      fake.client.makePostRequest = async () => {
        throw conflict;
      };
      return fake;
    };
    const found = throwing({
      partyDetails: [{ party: input.partyId, isLocal: true }],
    });
    await expect(
      createNodeSdkPartyPort({ ledgerClient: found.client }).allocate(
        allocation,
      ),
    ).resolves.toEqual({ outcome: "already-existed" });
    expect(found.gets).toEqual([
      `https://participant.example/v2/parties/${encodeURIComponent(input.partyId)}`,
    ]);
    // The lookup names the same identity provider the allocation does.
    const scoped = throwing({
      partyDetails: [{ party: input.partyId, isLocal: true }],
    });
    await expect(
      createNodeSdkPartyPort({
        ledgerClient: scoped.client,
        identityProviderId: "idp-1",
      }).allocate(allocation),
    ).resolves.toEqual({ outcome: "already-existed" });
    expect(scoped.gets).toEqual([
      `https://participant.example/v2/parties/${encodeURIComponent(input.partyId)}?identity-provider-id=idp-1`,
    ]);
    // A party that exists but is not hosted on this participant is never confirmed.
    const notHosted = throwing({
      partyDetails: [{ party: input.partyId, isLocal: false }],
    });
    await expect(
      createNodeSdkPartyPort({ ledgerClient: notHosted.client }).allocate(
        allocation,
      ),
    ).rejects.toBe(conflict);
    const missing = throwing({ partyDetails: [] });
    await expect(
      createNodeSdkPartyPort({ ledgerClient: missing.client }).allocate(
        allocation,
      ),
    ).rejects.toBe(conflict);
    // A 409 that is not ALREADY_EXISTS (an overloaded participant) is not looked up.
    const overloaded = fakeClient();
    const backpressure = Object.assign(new Error("busy"), {
      status: 409,
      context: { code: "SEQUENCER_BACKPRESSURE" },
    });
    overloaded.client.makePostRequest = async () => {
      throw backpressure;
    };
    await expect(
      createNodeSdkPartyPort({ ledgerClient: overloaded.client }).allocate(
        allocation,
      ),
    ).rejects.toBe(backpressure);
    expect(overloaded.gets).toEqual([]);
  });

  it("looks the party up: 404 is not found, isLocal false is not hosted here, other errors pass through", async () => {
    const input = await partyInput();
    const lookup = (answer: () => unknown) => {
      const fake = fakeClient();
      fake.client.makeGetRequest = async <T>(url: string) => {
        fake.gets.push(url);
        return answer() as T;
      };
      return createNodeSdkPartyPort({ ledgerClient: fake.client }).findParty(
        input,
      );
    };
    await expect(
      lookup(() => {
        throw Object.assign(new Error("not found"), { status: 404 });
      }),
    ).resolves.toEqual({ exists: false });
    await expect(
      lookup(() => ({
        partyDetails: [{ party: input.partyId, isLocal: true }],
      })),
    ).resolves.toEqual({ exists: true, hostedHere: true });
    await expect(
      lookup(() => ({
        partyDetails: [{ party: input.partyId, isLocal: false }],
      })),
    ).resolves.toEqual({ exists: true, hostedHere: false });
    await expect(
      lookup(() => ({
        partyDetails: [{ party: "other::1220", isLocal: true }],
      })),
    ).resolves.toEqual({ exists: false });
    const down = { status: 503 };
    await expect(
      lookup(() => {
        throw down;
      }),
    ).rejects.toBe(down);
    await expect(lookup(() => ({}))).rejects.toMatchObject({
      code: "TRANSPORT_INVALID_RESPONSE",
    });
  });
});
