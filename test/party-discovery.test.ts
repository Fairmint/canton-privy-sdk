/**
 * Party discovery before onboarding (`listParties`, `listCantonPrivyParties`, the short default hint) and the
 * onboarding `allocate` hook with its typed refusal.
 */
import { describe, expect, it, vi } from "vitest";

import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  CantonPrivyCip103Error,
  bytesToBase64,
  deriveCantonPrivyPartyHint,
  deriveCantonPrivyPartyId,
  suggestCantonPrivyPartyHint,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Client,
} from "../src/index.js";
import {
  createCantonPrivyFetchClient,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
} from "../src/browser.js";
import {
  CantonPrivyPartyRefusedError,
  createCantonPrivyCip103Backend,
  createCantonPrivyServer,
  type CantonPrivyPartyAllocateInput,
  type CantonPrivyServerAllocateInput,
} from "../src/server.js";
import {
  createNodeSdkPartyLedger,
  type CantonPrivyNodeSdkLedgerClient,
} from "../src/node-sdk.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  type TestKey,
  privyCantonWallet,
  signRawHashWith,
} from "./support.js";

type PartyLedger = ReturnType<typeof createTestPartyLedger>;

function envelope(
  op: string,
  account: CantonPrivyCip103Account,
  params: unknown,
) {
  return {
    protocol: CANTON_PRIVY_CIP103_PROTOCOL,
    version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
    op,
    account,
    params,
  };
}

function accountOf(
  key: TestKey,
  partyHint = "alice",
): CantonPrivyCip103Account {
  return {
    partyId: `${partyHint}::${key.fingerprint}`,
    publicKeyBase64: key.publicKeyBase64,
  };
}

async function backendWith(
  partyLedger: PartyLedger | null,
  allocate?: (input: CantonPrivyPartyAllocateInput<string>) => Promise<void>,
  onAllocated?: () => void,
) {
  return createCantonPrivyCip103Backend<string>({
    audience: AUDIENCE,
    secret: SECRET,
    ledger: createTestLedger(),
    synchronizerId: SYNCHRONIZER,
    resolveAccount: async (_auth, claimed) => claimed,
    authorizeCommand: () => true,
    ...(partyLedger
      ? {
          onboarding: {
            ledger: partyLedger,
            authorizeParty: () => true,
            ...(allocate ? { allocate } : {}),
            ...(onAllocated ? { onAllocated } : {}),
          },
        }
      : {}),
  });
}

type Backend = Awaited<ReturnType<typeof backendWith>>;

function clientFor(
  backend: Backend,
  ops: string[] = [],
): CantonPrivyCip103Client {
  return createCantonPrivyFetchClient({
    url: "/api/canton",
    fetch: async (_url, init) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      ops.push(String(body["op"]));
      const response = await backend.handle(body, "session");
      return new Response(JSON.stringify(response.body), {
        status: response.status,
      });
    },
  });
}

function walletOf(key: TestKey) {
  return {
    kind: "user-signed" as const,
    privyWallet: privyCantonWallet(key),
    signRawHash: signRawHashWith(key),
    appConfirm: async () => true,
  };
}

/** Prepares, signs and allocates `alice::<key>` directly through the backend. */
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
      publicKeyBase64: key.publicKeyBase64,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(prepared.result.payloadHex)),
      ),
    }),
    "session",
  );
}

describe("suggestCantonPrivyPartyHint", () => {
  it("is short and readable, from the app's base name or wallet", () => {
    expect(suggestCantonPrivyPartyHint()).toBe("wallet");
    expect(suggestCantonPrivyPartyHint({ base: "Nick O'Brien" })).toBe(
      "nick-o-brien",
    );
    expect(suggestCantonPrivyPartyHint({ base: "nick.s+test" })).toBe(
      "nick-s-test",
    );
    expect(suggestCantonPrivyPartyHint({ base: "José" })).toBe("jose");
    expect(suggestCantonPrivyPartyHint({ base: "  ***  " })).toBe("wallet");
    expect(
      suggestCantonPrivyPartyHint({ base: "a-very-long-display-name-indeed" }),
    ).toBe("a-very-long-display-name");
  });

  it("appends -2, -3, ... to avoid the hints already taken", () => {
    expect(suggestCantonPrivyPartyHint({ taken: ["wallet"] })).toBe("wallet-2");
    expect(
      suggestCantonPrivyPartyHint({
        base: "nick",
        taken: ["nick", "nick-2", "wallet"],
      }),
    ).toBe("nick-3");
  });

  it("gives a hint deriveCantonPrivyPartyId accepts", async () => {
    const key = await createEd25519Key();
    const hint = suggestCantonPrivyPartyHint({ base: "Nick" });
    expect(deriveCantonPrivyPartyId(key.publicKeyBase64, hint)).toBe(
      `nick::${key.fingerprint}`,
    );
  });
});

describe("backend listParties", () => {
  it("lists only the key's parties, sorted, with hostedHere, and never records or looks up when complete", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: true,
      existing: [
        `zed::${key.fingerprint}`,
        legacy,
        `alice::${other.fingerprint}`,
      ],
      notHosted: [`elsewhere::${key.fingerprint}`],
    });
    // A port that answers a foreign party is filtered again by the backend.
    partyLedger.listPartiesMock.mockImplementationOnce(async () => ({
      parties: [
        { partyId: `zed::${key.fingerprint}`, hostedHere: true },
        { partyId: legacy, hostedHere: true },
        { partyId: `elsewhere::${key.fingerprint}`, hostedHere: false },
        { partyId: `alice::${other.fingerprint}`, hostedHere: true },
      ],
      complete: true,
    }));
    const onAllocated = vi.fn();
    const backend = await backendWith(partyLedger, undefined, onAllocated);
    const response = await backend.handle(
      envelope("listParties", accountOf(key, "anything"), {}),
      "session",
    );
    expect(response).toEqual({
      status: 200,
      body: {
        result: {
          parties: [
            {
              partyId: `elsewhere::${key.fingerprint}`,
              partyHint: "elsewhere",
              hostedHere: false,
            },
            {
              partyId: legacy,
              partyHint: deriveCantonPrivyPartyHint(key.publicKeyBase64),
              hostedHere: true,
            },
            {
              partyId: `zed::${key.fingerprint}`,
              partyHint: "zed",
              hostedHere: true,
            },
          ],
          complete: true,
        },
      },
    });
    expect(partyLedger.findPartyMock).not.toHaveBeenCalled();
    expect(onAllocated).not.toHaveBeenCalled();
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
  });

  it("looks up the requested hints and the rc.6 default exactly when the list is incomplete", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: { complete: false },
      existing: [legacy, `wallet::${key.fingerprint}`],
    });
    // The truncated list saw neither party.
    partyLedger.listPartiesMock.mockResolvedValueOnce({
      parties: [],
      complete: false,
    });
    const backend = await backendWith(partyLedger);
    const response = await backend.handle(
      envelope("listParties", accountOf(key), {
        hints: ["wallet", "wallet-2"],
      }),
      "session",
    );
    expect(response.body).toEqual({
      result: {
        parties: [
          {
            partyId: legacy,
            partyHint: deriveCantonPrivyPartyHint(key.publicKeyBase64),
            hostedHere: true,
          },
          {
            partyId: `wallet::${key.fingerprint}`,
            partyHint: "wallet",
            hostedHere: true,
          },
        ],
        complete: false,
      },
    });
    expect(partyLedger.findPartyMock).toHaveBeenCalledTimes(3);
  });

  it("answers exact lookups only with a port that cannot list", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const backend = await backendWith(
      createTestPartyLedger({ lookup: true, existing: [legacy] }),
    );
    const response = await backend.handle(
      envelope("listParties", accountOf(key), undefined),
      "session",
    );
    expect(response.body).toMatchObject({
      result: {
        parties: [{ partyId: legacy, hostedHere: true }],
        complete: false,
      },
    });
  });

  it("is -32601 without a port that can list or look up, and refuses bad params as not submitted", async () => {
    const key = await createEd25519Key();
    const none = await backendWith(createTestPartyLedger());
    expect(
      (await none.handle(envelope("listParties", accountOf(key), {}), "s"))
        .body,
    ).toMatchObject({ error: { code: -32601 } });
    const noOnboarding = await backendWith(null);
    expect(
      (
        await noOnboarding.handle(
          envelope("listParties", accountOf(key), {}),
          "s",
        )
      ).body,
    ).toMatchObject({ error: { code: -32601 } });

    const backend = await backendWith(
      createTestPartyLedger({ lookup: true, list: true }),
    );
    for (const params of [
      { hints: "wallet" },
      { hints: ["a::b"] },
      { hints: ["wallet:"] },
      { hints: ["my/app"] },
      // Within the identifier bound, but a party ID over 255 characters (a 68-character fingerprint and `::`).
      { hints: ["a".repeat(300)] },
      { hints: ["a".repeat(186)] },
      { hints: Array.from({ length: 17 }, (_, index) => `h${index}`) },
      { other: true },
    ]) {
      expect(
        (
          await backend.handle(
            envelope("listParties", accountOf(key), params),
            "s",
          )
        ).body,
      ).toMatchObject({ error: { code: -32602, data: { submitted: false } } });
    }
    // The longest hint that still gives a 255-character party ID is listed.
    expect(
      (
        await backend.handle(
          envelope("listParties", accountOf(key), {
            hints: ["a".repeat(185)],
          }),
          "s",
        )
      ).body,
    ).toMatchObject({ result: { parties: [] } });
    // A key that is not the account's namespace is refused before the ledger.
    const other = await createEd25519Key();
    expect(
      (
        await backend.handle(
          envelope(
            "listParties",
            {
              partyId: `x::${other.fingerprint}`,
              publicKeyBase64: key.publicKeyBase64,
            },
            {},
          ),
          "s",
        )
      ).body,
    ).toMatchObject({ error: { code: 4100 } });
  });

  it("marks a ledger failure as not submitted", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true, list: true });
    partyLedger.listPartiesMock.mockRejectedValueOnce({ status: 503 });
    const backend = await backendWith(partyLedger);
    expect(
      (await backend.handle(envelope("listParties", accountOf(key), {}), "s"))
        .body,
    ).toMatchObject({ error: { code: -32603, data: { submitted: false } } });
  });

  it("stops the fallback lookups when the request's signal aborts", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: { complete: false },
    });
    // The first lookup stalls; the port's lookup takes no signal.
    partyLedger.findPartyMock.mockImplementationOnce(
      () => new Promise(() => undefined),
    );
    const backend = await backendWith(partyLedger);
    const controller = new AbortController();
    const pending = backend.handle(
      envelope("listParties", accountOf(key), { hints: ["wallet"] }),
      "session",
      { signal: controller.signal },
    );
    await vi.waitFor(() => {
      expect(partyLedger.findPartyMock).toHaveBeenCalledTimes(1);
    });
    controller.abort();
    expect((await pending).body).toMatchObject({
      error: { data: { submitted: false } },
    });
    expect(partyLedger.findPartyMock).toHaveBeenCalledTimes(1);

    // Already aborted: no lookup at all.
    const before = partyLedger.findPartyMock.mock.calls.length;
    const aborted = new AbortController();
    aborted.abort();
    expect(
      (
        await backend.handle(
          envelope("listParties", accountOf(key), { hints: ["wallet"] }),
          "session",
          { signal: aborted.signal },
        )
      ).body,
    ).toMatchObject({ error: { data: { submitted: false } } });
    expect(partyLedger.findPartyMock.mock.calls.length).toBe(before);
  });

  it("still looks up the rc.6 default and requested hints a complete (possibly cached) list does not show", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true, list: true });
    // Another server instance allocated `wallet` after this port's cached scan: the list does not show it.
    partyLedger.listPartiesMock.mockResolvedValueOnce({
      parties: [],
      complete: true,
    });
    partyLedger.parties.add(`wallet::${key.fingerprint}`);
    const backend = await backendWith(partyLedger);
    const body = (
      await backend.handle(
        envelope("listParties", accountOf(key), { hints: ["wallet"] }),
        "s",
      )
    ).body;
    expect(body).toMatchObject({
      result: {
        parties: [{ partyId: `wallet::${key.fingerprint}`, hostedHere: true }],
      },
    });
    expect(partyLedger.findPartyMock).toHaveBeenCalled();
  });

  it("skips a failed exact lookup when the list is complete, instead of failing the listing", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: true,
      existing: [`nick::${key.fingerprint}`],
    });
    partyLedger.findPartyMock.mockRejectedValue(new Error("lookup down"));
    const backend = await backendWith(partyLedger);
    expect(
      (
        await backend.handle(
          envelope("listParties", accountOf(key), { hints: ["wallet"] }),
          "s",
        )
      ).body,
    ).toMatchObject({
      result: {
        parties: [{ partyId: `nick::${key.fingerprint}` }],
        complete: true,
      },
    });
  });

  it("does not wait on a listParties port that ignores the request's signal", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true, list: true });
    partyLedger.listPartiesMock.mockImplementationOnce(
      () => new Promise(() => undefined),
    );
    const backend = await backendWith(partyLedger);
    const controller = new AbortController();
    const pending = backend.handle(
      envelope("listParties", accountOf(key), {}),
      "s",
      {
        signal: controller.signal,
      },
    );
    await vi.waitFor(() => {
      expect(partyLedger.listPartiesMock).toHaveBeenCalledTimes(1);
    });
    controller.abort();
    expect((await pending).body).toMatchObject({
      error: { data: { submitted: false } },
    });
    // Already aborted: the port is never called.
    const aborted = new AbortController();
    aborted.abort();
    await backend.handle(envelope("listParties", accountOf(key), {}), "s", {
      signal: aborted.signal,
    });
    expect(partyLedger.listPartiesMock).toHaveBeenCalledTimes(1);
    expect(partyLedger.findPartyMock).not.toHaveBeenCalled();
  });

  it("marks requested hints it cannot check: an incomplete list without findParty answers hintsChecked: false", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      existing: [`wallet::${key.fingerprint}`],
    });
    const backend = await backendWith(partyLedger);
    // The scanned parties are still answered; only the hints are marked unchecked.
    expect(
      (
        await backend.handle(
          envelope("listParties", accountOf(key), { hints: ["wallet-2"] }),
          "s",
        )
      ).body,
    ).toEqual({
      result: {
        parties: [
          {
            partyId: `wallet::${key.fingerprint}`,
            partyHint: "wallet",
            hostedHere: true,
          },
        ],
        complete: false,
        hintsChecked: false,
      },
    });
    partyLedger.parties.clear();
    // Without hints, the incomplete list itself is still answered.
    expect(
      (await backend.handle(envelope("listParties", accountOf(key), {}), "s"))
        .body,
    ).toEqual({ result: { parties: [], complete: false } });
  });
});

describe("listCantonPrivyParties and the default onboarding", () => {
  it("still recovers a hosted party an incomplete scan found when the backend cannot check the hints", async () => {
    const key = await createEd25519Key();
    const walletParty = `wallet::${key.fingerprint}`;
    // Onboarded as wallet while the list was complete; the participant has since outgrown the scan, without findParty.
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      existing: [walletParty],
    });
    const backend = clientFor(await backendWith(partyLedger));
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend }),
    ).resolves.toEqual({
      parties: [
        { partyId: walletParty, partyHint: "wallet", hostedHere: true },
      ],
      complete: false,
      suggestedHint: deriveCantonPrivyPartyHint(key.publicKeyBase64),
    });
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({ wallet, audience: AUDIENCE, backend }),
    ).resolves.toMatchObject({ partyId: walletParty });
    // No second party for the same key.
    expect(
      partyLedger.parties.has(deriveCantonPrivyPartyId(key.publicKeyBase64)),
    ).toBe(false);
    // Without findParty the port re-prepares the same party, and the ledger reports it already existed.
    expect(partyLedger.generateTopology).toHaveBeenCalledWith(
      expect.objectContaining({ partyHint: "wallet" }),
    );
  });

  it("offers no hint when the unchecked list already holds the rc.6 default", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      existing: [legacy],
    });
    const backend = clientFor(await backendWith(partyLedger));
    // Listing cannot confirm any free hint: it refuses rather than suggesting the found party's hint.
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend }),
    ).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
    // Default onboarding still recovers it.
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend,
      }),
    ).resolves.toMatchObject({
      partyId: legacy,
    });
  });

  it("falls back to the rc.6 default when the backend cannot check the suggested hints", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    // wallet exists but lies beyond the truncated list, and the port cannot look it up.
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      existing: [`wallet::${key.fingerprint}`],
    });
    partyLedger.listPartiesMock.mockResolvedValue({
      parties: [],
      complete: false,
    });
    const backend = clientFor(await backendWith(partyLedger));
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend }),
    ).resolves.toEqual({
      parties: [],
      complete: false,
      suggestedHint: deriveCantonPrivyPartyHint(key.publicKeyBase64),
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend,
      }),
    ).resolves.toMatchObject({ partyId: legacy, outcome: "created" });
  });

  it("keeps the rc.6 default instead of a new short hint when an incomplete list shows no hosted party", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: { complete: false },
    });
    const backend = clientFor(await backendWith(partyLedger));
    const first = await onboardCantonPrivyParty({
      wallet: walletOf(key),
      audience: AUDIENCE,
      backend,
    });
    expect(first).toMatchObject({ partyId: legacy, outcome: "created" });
    // The same party every time: a repeat recovers it rather than opening wallet.
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend,
      }),
    ).resolves.toMatchObject({ partyId: legacy, outcome: "recovered" });
    expect(partyLedger.parties.has(`wallet::${key.fingerprint}`)).toBe(false);
  });

  it("returns the found parties and a suggestion unique among them", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: true,
      existing: [`nick::${key.fingerprint}`, `wallet::${key.fingerprint}`],
    });
    const backend = clientFor(await backendWith(partyLedger));
    const found = await listCantonPrivyParties({
      wallet: walletOf(key),
      backend,
      hintBase: "Nick",
    });
    expect(found).toEqual({
      parties: [
        {
          partyId: `nick::${key.fingerprint}`,
          partyHint: "nick",
          hostedHere: true,
        },
        {
          partyId: `wallet::${key.fingerprint}`,
          partyHint: "wallet",
          hostedHere: true,
        },
      ],
      complete: true,
      suggestedHint: "nick-2",
    });
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend }),
    ).resolves.toMatchObject({ suggestedHint: "wallet-2" });
  });

  it("refuses a managed wallet and a backend answer outside the key's namespace", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key();
    await expect(
      listCantonPrivyParties({
        wallet: { ...walletOf(key), kind: "privy-managed" } as never,
        backend: clientFor(await backendWith(null)),
      }),
    ).rejects.toMatchObject({ code: "WALLET_KIND_UNSUPPORTED" });
    const lying: CantonPrivyCip103Client = {
      call: async () =>
        ({
          parties: [
            {
              partyId: `x::${other.fingerprint}`,
              partyHint: "x",
              hostedHere: true,
            },
          ],
          complete: true,
        }) as never,
    };
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend: lying }),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
  });

  it("lists nothing and suggests the rc.6 default against a backend without listParties, without findParty", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const partyLedger = createTestPartyLedger({
      lookup: true,
      existing: [legacy],
    });
    const inner = clientFor(await backendWith(partyLedger));
    const ops: string[] = [];
    const rc6: CantonPrivyCip103Client = {
      call: async (op, account, params, options) => {
        ops.push(op);
        if (op === "listParties") {
          throw new CantonPrivyCip103Error(-32601, "Unknown operation.");
        }
        return inner.call(op, account, params, options);
      },
    };
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend: rc6 }),
    ).resolves.toEqual({
      parties: [],
      complete: false,
      suggestedHint: deriveCantonPrivyPartyHint(key.publicKeyBase64),
    });
    // Listing never calls findParty, which records the party on a server with onAllocated.
    expect(ops).toEqual(["listParties"]);
    ops.length = 0;
    // Default onboarding keeps the rc.6 hint, so the existing party is recovered.
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend: rc6,
      }),
    ).resolves.toMatchObject({ partyId: legacy, outcome: "recovered" });
    expect(ops).toEqual(["listParties", "findParty"]);
  });

  it("never records a party while listing on a server with onAllocated and no writes", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const onAllocated = vi.fn();
    const writes = vi.fn(() => false);
    for (const list of [true, false]) {
      const partyLedger = createTestPartyLedger({
        lookup: true,
        list,
        existing: [legacy],
      });
      const server = await createCantonPrivyServer({
        ledger: createTestLedger(),
        audience: AUDIENCE,
        network: "canton:devnet",
        secret: SECRET,
        synchronizerId: SYNCHRONIZER,
        verifyRequest: async () => ({
          subject: "user-1",
          identity: {
            linked_accounts: [
              {
                type: "wallet",
                chain_type: "canton",
                wallet_client_type: "privy",
                address: key.address,
              },
            ],
          },
        }),
        writes,
        onboarding: { ledger: partyLedger, onAllocated },
      });
      const ops: string[] = [];
      const backend = createCantonPrivyFetchClient({
        url: "https://app.example/api/canton",
        fetch: async (url, init) => {
          ops.push(
            String((JSON.parse(String(init?.body)) as { op: unknown }).op),
          );
          return server.handle(new Request(url, init));
        },
      });
      const found = await listCantonPrivyParties({
        wallet: walletOf(key),
        backend,
      });
      expect(found.parties.map((party) => party.partyId)).toEqual([legacy]);
      expect(ops).toEqual(["listParties"]);
    }
    expect(onAllocated).not.toHaveBeenCalled();
    expect(writes).not.toHaveBeenCalled();
  });

  it("falls back to the rc.6 default when resolveAccount refuses listParties (4100)", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: true,
      existing: [legacy],
    });
    // An rc.6-era resolveAccount that allows only the ops it knew.
    const backend = await createCantonPrivyCip103Backend<string>({
      audience: AUDIENCE,
      secret: SECRET,
      ledger: createTestLedger(),
      synchronizerId: SYNCHRONIZER,
      resolveAccount: async (_auth, claimed, context) =>
        ["findParty", "prepareParty", "allocateParty"].includes(context.op)
          ? claimed
          : null,
      authorizeCommand: () => true,
      onboarding: { ledger: partyLedger, authorizeParty: () => true },
    });
    const ops: string[] = [];
    const client = clientFor(backend, ops);
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend: client }),
    ).resolves.toMatchObject({ parties: [], complete: false });
    ops.length = 0;
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend: client,
      }),
    ).resolves.toMatchObject({ partyId: legacy, outcome: "recovered" });
    expect(ops).toEqual(["listParties", "findParty"]);
  });

  it("suggests only a hint the backend looked up, on a lookup-only port with wallet to wallet-4 taken", async () => {
    const key = await createEd25519Key();
    const taken = ["wallet", "wallet-2", "wallet-3", "wallet-4"].map(
      (hint) => `${hint}::${key.fingerprint}`,
    );
    const partyLedger = createTestPartyLedger({
      lookup: true,
      existing: taken,
    });
    const ops: string[] = [];
    const backend = clientFor(await backendWith(partyLedger), ops);
    const found = await listCantonPrivyParties({
      wallet: walletOf(key),
      backend,
    });
    expect(found.complete).toBe(false);
    expect(found.parties.map((party) => party.partyHint)).toEqual([
      "wallet",
      "wallet-2",
      "wallet-3",
      "wallet-4",
    ]);
    expect(found.suggestedHint).toBe("wallet-5");
    expect(ops).toEqual(["listParties", "listParties"]);
    const looked = partyLedger.findPartyMock.mock.calls.map(
      ([input]) => input.partyId,
    );
    expect(looked).toContain(`wallet-5::${key.fingerprint}`);
    // Default onboarding recovers the first hosted party rather than creating wallet-5.
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend,
      }),
    ).resolves.toMatchObject({
      partyId: `wallet::${key.fingerprint}`,
      outcome: "recovered",
    });
    // Creating another uses the confirmed suggestion.
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend,
        partyHint: found.suggestedHint,
      }),
    ).resolves.toMatchObject({
      partyId: `wallet-5::${key.fingerprint}`,
      outcome: "created",
    });
  });

  it("gives up with STATE_CONFLICT when no suggested hint can be confirmed free", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      lookup: true,
      existing: Array.from(
        { length: 16 },
        (_, index) =>
          `${index === 0 ? "wallet" : `wallet-${index + 1}`}::${key.fingerprint}`,
      ),
    });
    const backend = clientFor(await backendWith(partyLedger));
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    // Default onboarding needs no free hint when it found a hosted party: it recovers it.
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({ wallet, audience: AUDIENCE, backend }),
    ).resolves.toMatchObject({
      partyId: `wallet::${key.fingerprint}`,
      outcome: "recovered",
    });
    expect(wallet.signRawHash).not.toHaveBeenCalled();
  });

  it("recovers an existing long-hint party by default without signing", async () => {
    const key = await createEd25519Key();
    const legacy = deriveCantonPrivyPartyId(key.publicKeyBase64);
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: true,
      existing: [`aaa::${key.fingerprint}`, legacy],
    });
    const ops: string[] = [];
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        backend: clientFor(await backendWith(partyLedger), ops),
      }),
    ).resolves.toMatchObject({ partyId: legacy, outcome: "recovered" });
    expect(ops).toEqual(["listParties", "findParty"]);
    expect(wallet.signRawHash).not.toHaveBeenCalled();
  });

  it("recovers another hosted party, and creates a short new one when only unhosted parties exist", async () => {
    const key = await createEd25519Key();
    const hosted = createTestPartyLedger({
      lookup: true,
      list: true,
      existing: [`savings::${key.fingerprint}`],
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend: clientFor(await backendWith(hosted)),
      }),
    ).resolves.toMatchObject({
      partyId: `savings::${key.fingerprint}`,
      outcome: "recovered",
    });

    const unhosted = createTestPartyLedger({
      lookup: true,
      list: true,
      notHosted: [`nick::${key.fingerprint}`],
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend: clientFor(await backendWith(unhosted)),
        hintBase: "Nick",
      }),
    ).resolves.toMatchObject({
      partyId: `nick-2::${key.fingerprint}`,
      outcome: "created",
    });
  });

  it("creates another party under the hint the app chose", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      lookup: true,
      list: true,
      existing: [`wallet::${key.fingerprint}`],
    });
    const backend = clientFor(await backendWith(partyLedger));
    const { suggestedHint } = await listCantonPrivyParties({
      wallet: walletOf(key),
      backend,
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend,
        partyHint: suggestedHint,
      }),
    ).resolves.toMatchObject({
      partyId: `wallet-2::${key.fingerprint}`,
      outcome: "created",
    });
  });
});

describe("onboarding allocate hook", () => {
  it("wraps the ledger allocation with the verified party, then onAllocated", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true });
    const order: string[] = [];
    const hook = vi.fn(async (input: CantonPrivyPartyAllocateInput<string>) => {
      order.push("lock");
      const result = await input.allocate();
      // A second call shares the first allocation.
      await input.allocate();
      order.push(`persist:${result.outcome}`);
    });
    const onAllocated = vi.fn(() => {
      order.push("onAllocated");
    });
    const backend = await backendWith(partyLedger, hook, onAllocated);
    const response = await allocateDirectly(backend, key);
    expect(response.body).toMatchObject({
      result: { partyId: `alice::${key.fingerprint}`, outcome: "created" },
    });
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    expect(hook.mock.calls[0]?.[0]).toMatchObject({
      auth: "session",
      partyId: `alice::${key.fingerprint}`,
      partyHint: "alice",
      account: { partyId: `alice::${key.fingerprint}` },
    });
    expect(order).toEqual(["lock", "persist:created", "onAllocated"]);
  });

  it("answers a refusal before allocate() as Party not allowed, not submitted", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true });
    const backend = await backendWith(partyLedger, async () => {
      throw new CantonPrivyPartyRefusedError();
    });
    const response = await allocateDirectly(backend, key);
    expect(response).toEqual({
      status: 400,
      body: {
        error: {
          code: -32000,
          message: "Party not allowed.",
          data: { category: "not-allowed", submitted: false },
        },
      },
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("sends the refusal's reason as data.reason, and the browser surfaces it as the error's reason", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true });
    const reason = "stored-party-referenced";
    const backend = await backendWith(partyLedger, async () => {
      throw new CantonPrivyPartyRefusedError("row 42 is named by trades", {
        reason,
      });
    });
    const response = await allocateDirectly(backend, key);
    // The server-side message stays on the server: only the reason travels.
    expect(response.body).toEqual({
      error: {
        code: -32000,
        message: "Party not allowed.",
        data: { category: "not-allowed", reason, submitted: false },
      },
    });
    const refused = await onboardCantonPrivyParty({
      wallet: walletOf(key),
      audience: AUDIENCE,
      backend: clientFor(backend),
      partyHint: "alice",
    }).catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(CantonPrivyCip103Error);
    expect(refused).toMatchObject({ code: -32000, reason });
    expect(partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("leaves out a reason that is empty, multi-line or too long", async () => {
    for (const reason of [
      "  ",
      "two\nlines",
      "two\u2028lines",
      "two\u2029lines",
      "two\u0085lines",
      "x".repeat(301),
    ]) {
      expect(new CantonPrivyPartyRefusedError("x", { reason }).reason).toBe(
        undefined,
      );
    }
    expect(
      new CantonPrivyPartyRefusedError("x", { reason: " padded " }).reason,
    ).toBe("padded");
    const key = await createEd25519Key();
    const backend = await backendWith(
      createTestPartyLedger({ lookup: true }),
      async () => {
        throw new CantonPrivyPartyRefusedError("x", { reason: "a\nb" });
      },
    );
    expect((await allocateDirectly(backend, key)).body).toEqual({
      error: {
        code: -32000,
        message: "Party not allowed.",
        data: { category: "not-allowed", submitted: false },
      },
    });
  });

  it("answers authorizeParty's refusal with its reason before anything is prepared", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true });
    const backend = await createCantonPrivyCip103Backend<string>({
      audience: AUDIENCE,
      secret: SECRET,
      ledger: createTestLedger(),
      synchronizerId: SYNCHRONIZER,
      resolveAccount: async (_auth, claimed) => claimed,
      authorizeCommand: () => true,
      onboarding: {
        ledger: partyLedger,
        authorizeParty: () => {
          throw new CantonPrivyPartyRefusedError("held", {
            reason: "stored-elsewhere",
          });
        },
      },
    });
    const response = await backend.handle(
      envelope("prepareParty", accountOf(key), {
        requestId: "party-1",
        partyHint: "alice",
      }),
      "session",
    );
    expect(response.body).toMatchObject({
      error: {
        code: -32000,
        message: "Party not allowed.",
        data: { category: "not-allowed", reason: "stored-elsewhere" },
      },
    });
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
  });

  it("answers another failure before allocate(), or no allocate() at all, as -32603 not submitted", async () => {
    const key = await createEd25519Key();
    for (const hook of [
      async () => {
        throw new Error("lock unavailable");
      },
      async () => undefined,
    ]) {
      const partyLedger = createTestPartyLedger({ lookup: true });
      const backend = await backendWith(partyLedger, hook);
      expect((await allocateDirectly(backend, key)).body).toMatchObject({
        error: { code: -32603, data: { submitted: false } },
      });
      expect(partyLedger.allocate).not.toHaveBeenCalled();
    }
  });

  it("keeps any failure after allocate() as outcome unknown, a late refusal included", async () => {
    const key = await createEd25519Key();
    for (const hook of [
      async (input: CantonPrivyPartyAllocateInput<string>) => {
        await input.allocate();
        throw new Error("persist failed");
      },
      async (input: CantonPrivyPartyAllocateInput<string>) => {
        await input.allocate();
        throw new CantonPrivyPartyRefusedError();
      },
    ]) {
      const partyLedger = createTestPartyLedger({ lookup: true });
      const backend = await backendWith(partyLedger, hook);
      const response = await allocateDirectly(backend, key);
      expect(response.body).toMatchObject({ error: { code: -32002 } });
      expect(
        (response.body as { error: { data?: Record<string, unknown> } }).error
          .data?.["submitted"],
      ).toBeUndefined();
      expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
    }
    // A ledger failure inside the hook is outcome unknown too.
    const partyLedger = createTestPartyLedger({ lookup: true });
    partyLedger.allocate.mockRejectedValueOnce({ status: 503 });
    const backend = await backendWith(partyLedger, async (input) => {
      await input.allocate();
    });
    expect((await allocateDirectly(backend, key)).body).toMatchObject({
      error: { code: -32002 },
    });
  });

  it("hands the hook only a checked outcome, and passes the request's signal", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true });
    partyLedger.allocate.mockResolvedValueOnce({ outcome: "bogus" } as never);
    let seen: unknown;
    const backend = await backendWith(partyLedger, async (input) => {
      seen = await input.allocate().catch((error: unknown) => error);
      if (seen instanceof Error) throw seen;
    });
    const response = await allocateDirectly(backend, key);
    expect(response.body).toMatchObject({ error: { code: -32002 } });
    expect(seen).toBeInstanceOf(Error);

    const signals: (AbortSignal | undefined)[] = [];
    const withSignal = await backendWith(
      createTestPartyLedger({ lookup: true }),
      async (input) => {
        signals.push(input.signal);
        await input.allocate();
      },
    );
    const controller = new AbortController();
    const original = withSignal.handle;
    const signalled = {
      handle: (body: unknown, auth: string) =>
        original(body, auth, { signal: controller.signal }),
    };
    await allocateDirectly(signalled as Backend, key);
    expect(signals).toEqual([controller.signal]);
  });

  it("refuses allocate() once the hook returned", async () => {
    const key = await createEd25519Key();
    let late: (() => Promise<unknown>) | undefined;
    const partyLedger = createTestPartyLedger({ lookup: true });
    const backend = await backendWith(partyLedger, async (input) => {
      late = input.allocate;
      await input.allocate();
    });
    await allocateDirectly(backend, key);
    await expect(late?.()).rejects.toThrow(/after the allocate hook/u);
    expect(partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it("createCantonPrivyServer hands the hook the verified caller, and lists parties without the writes gate", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ lookup: true, list: true });
    const hook = vi.fn(
      async (
        input: CantonPrivyServerAllocateInput<{ readonly tier: string }>,
      ) => {
        if (input.caller.app?.tier !== "gold") {
          throw new CantonPrivyPartyRefusedError();
        }
        await input.allocate();
      },
    );
    const writes = vi.fn(() => true);
    const server = await createCantonPrivyServer<{ readonly tier: string }>({
      ledger: createTestLedger(),
      audience: AUDIENCE,
      network: "canton:devnet",
      secret: SECRET,
      synchronizerId: SYNCHRONIZER,
      verifyRequest: async () => ({
        subject: "user-1",
        identity: {
          linked_accounts: [
            {
              type: "wallet",
              chain_type: "canton",
              wallet_client_type: "privy",
              address: key.address,
            },
          ],
        },
        app: { tier: "gold" },
      }),
      writes,
      onboarding: { ledger: partyLedger, allocate: hook },
    });
    const backend = createCantonPrivyFetchClient({
      url: "https://app.example/api/canton",
      fetch: async (url, init) => server.handle(new Request(url, init)),
    });
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), backend }),
    ).resolves.toEqual({
      parties: [],
      complete: true,
      suggestedHint: "wallet",
    });
    expect(writes).not.toHaveBeenCalled();
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        backend,
      }),
    ).resolves.toMatchObject({
      partyId: `wallet::${key.fingerprint}`,
      outcome: "created",
    });
    expect(hook.mock.calls[0]?.[0]).toMatchObject({
      caller: { subject: "user-1", app: { tier: "gold" } },
      partyId: `wallet::${key.fingerprint}`,
      partyHint: "wallet",
    });
    expect(hook.mock.calls[0]?.[0]).not.toHaveProperty("auth");
  });
});

describe("createNodeSdkPartyLedger listParties", () => {
  function pagedClient(pages: readonly Record<string, unknown>[]) {
    const gets: string[] = [];
    let index = 0;
    const client: CantonPrivyNodeSdkLedgerClient = {
      getApiUrl: () => "https://participant.example",
      makeGetRequest: async <T>(url: string) => {
        gets.push(url);
        const page = pages[Math.min(index, pages.length - 1)];
        index += 1;
        return page as T;
      },
      makePostRequest: async <T>() => ({}) as T,
    };
    return { client, gets };
  }

  it("pages GET /v2/parties and keeps the key's parties only", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key();
    const { client, gets } = pagedClient([
      {
        partyDetails: [
          { party: `a::${key.fingerprint}`, isLocal: true },
          { party: `b::${other.fingerprint}`, isLocal: true },
          { party: `x::y::${key.fingerprint}`, isLocal: true },
        ],
        nextPageToken: "p2",
      },
      {
        partyDetails: [{ party: `c::${key.fingerprint}`, isLocal: false }],
        nextPageToken: "",
      },
    ]);
    const port = createNodeSdkPartyLedger({
      ledgerClient: client,
      identityProviderId: "idp",
      listPageSize: 2,
    });
    await expect(
      port.listParties({
        publicKeyBase64: key.publicKeyBase64,
        publicKeyFingerprint: key.fingerprint,
      }),
    ).resolves.toEqual({
      parties: [
        { partyId: `a::${key.fingerprint}`, hostedHere: true },
        { partyId: `c::${key.fingerprint}`, hostedHere: false },
      ],
      complete: true,
    });
    expect(gets).toEqual([
      "https://participant.example/v2/parties?pageSize=2&identity-provider-id=idp",
      "https://participant.example/v2/parties?pageSize=2&pageToken=p2&identity-provider-id=idp",
    ]);
  });

  it("stops at listMaxPages or listTimeoutMs and answers complete: false", async () => {
    const key = await createEd25519Key();
    let token = 0;
    const endless: CantonPrivyNodeSdkLedgerClient = {
      getApiUrl: () => "https://participant.example",
      makeGetRequest: async <T>() => {
        token += 1;
        return {
          partyDetails: [
            { party: `p${token}::${key.fingerprint}`, isLocal: true },
          ],
          nextPageToken: `t${token}`,
        } as T;
      },
      makePostRequest: async <T>() => ({}) as T,
    };
    const input = {
      publicKeyBase64: key.publicKeyBase64,
      publicKeyFingerprint: key.fingerprint,
    };
    const byPages = await createNodeSdkPartyLedger({
      ledgerClient: endless,
      listMaxPages: 3,
    }).listParties(input);
    expect(byPages.complete).toBe(false);
    expect(byPages.parties).toHaveLength(3);

    let clock = 0;
    const byTime = createNodeSdkPartyLedger({
      ledgerClient: {
        ...endless,
        makeGetRequest: async <T>(url: string) => {
          clock += 600;
          return endless.makeGetRequest<T>(url, {});
        },
      },
      listTimeoutMs: 1_000,
      now: () => clock,
    });
    const timed = await byTime.listParties(input);
    expect(timed.complete).toBe(false);
    expect(timed.parties).toHaveLength(2);
  });

  it("bounds a stalled page by listTimeoutMs and stops a caller's wait on abort", async () => {
    const key = await createEd25519Key();
    const signals: (AbortSignal | undefined)[] = [];
    const stalled: CantonPrivyNodeSdkLedgerClient = {
      getApiUrl: () => "https://participant.example",
      makeGetRequest: <T>(
        _url: string,
        _config?: unknown,
        options?: { readonly signal?: AbortSignal },
      ) => {
        signals.push(options?.signal);
        return new Promise<T>(() => undefined);
      },
      makePostRequest: async <T>() => ({}) as T,
    };
    const input = {
      publicKeyBase64: key.publicKeyBase64,
      publicKeyFingerprint: key.fingerprint,
    };
    const port = createNodeSdkPartyLedger({
      ledgerClient: stalled,
      listTimeoutMs: 100,
      listCacheMs: 0,
    });
    const started = Date.now();
    await expect(port.listParties(input)).resolves.toEqual({
      parties: [],
      complete: false,
    });
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(signals[0]?.aborted).toBe(true);

    const slow = createNodeSdkPartyLedger({
      ledgerClient: stalled,
      listTimeoutMs: 60_000,
    });
    const controller = new AbortController();
    const waiting = slow.listParties({ ...input, signal: controller.signal });
    controller.abort();
    await expect(waiting).rejects.toMatchObject({ code: "TRANSPORT_FAILED" });
  });

  it("serves every key from one cached scan, shares a scan in flight, and adds parties it allocates", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key();
    const { client, gets } = pagedClient([
      {
        partyDetails: [
          { party: `a::${key.fingerprint}`, isLocal: true },
          { party: `b::${other.fingerprint}`, isLocal: true },
        ],
      },
    ]);
    let clock = 1_000;
    const port = createNodeSdkPartyLedger({
      ledgerClient: {
        ...client,
        makePostRequest: async <T>() =>
          ({ partyId: `new::${key.fingerprint}` }) as T,
      },
      now: () => clock,
    });
    const inputOf = (k: TestKey) => ({
      publicKeyBase64: k.publicKeyBase64,
      publicKeyFingerprint: k.fingerprint,
    });
    const [mine, theirs] = await Promise.all([
      port.listParties(inputOf(key)),
      port.listParties(inputOf(other)),
    ]);
    expect(mine.parties).toEqual([
      { partyId: `a::${key.fingerprint}`, hostedHere: true },
    ]);
    expect(theirs.parties).toEqual([
      { partyId: `b::${other.fingerprint}`, hostedHere: true },
    ]);
    expect(gets).toHaveLength(1);
    await port.allocate({
      partyId: `new::${key.fingerprint}`,
      partyHint: "new",
      synchronizerId: "sync",
      publicKeyBase64: key.publicKeyBase64,
      publicKeyFingerprint: key.fingerprint,
      multiHashHex: "1220",
      signatureBase64: "c2ln",
      topologyTransactions: ["dA=="],
      submissionId: "s",
    });
    clock += 1_000;
    await expect(port.listParties(inputOf(key))).resolves.toMatchObject({
      parties: [
        { partyId: `a::${key.fingerprint}`, hostedHere: true },
        { partyId: `new::${key.fingerprint}`, hostedHere: true },
      ],
      complete: true,
    });
    expect(gets).toHaveLength(1);
    clock += 30_000;
    await port.listParties(inputOf(key));
    expect(gets).toHaveLength(2);
  });

  it("lists a party it allocated even when a later scan's pages do not hold it yet", async () => {
    const key = await createEd25519Key();
    let clock = 0;
    const port = createNodeSdkPartyLedger({
      ledgerClient: {
        getApiUrl: () => "https://participant.example",
        makeGetRequest: async <T>() =>
          ({ partyDetails: [], nextPageToken: "" }) as T,
        makePostRequest: async <T>() =>
          ({ partyId: `fresh::${key.fingerprint}` }) as T,
      },
      listCacheMs: 1_000,
      listTimeoutMs: 1_000,
      now: () => clock,
    });
    await port.allocate({
      partyId: `fresh::${key.fingerprint}`,
      partyHint: "fresh",
      synchronizerId: "sync",
      publicKeyBase64: key.publicKeyBase64,
      publicKeyFingerprint: key.fingerprint,
      multiHashHex: "1220",
      signatureBase64: "c2ln",
      topologyTransactions: ["dA=="],
      submissionId: "fresh",
    });
    // A new scan starts after the allocation (no cached scan), and the participant's pages do not list it yet.
    clock = 1_500;
    await expect(
      port.listParties({
        publicKeyBase64: key.publicKeyBase64,
        publicKeyFingerprint: key.fingerprint,
      }),
    ).resolves.toMatchObject({
      parties: [{ partyId: `fresh::${key.fingerprint}`, hostedHere: true }],
    });
  });

  it("drops expired allocations when it records one, without listing", async () => {
    const key = await createEd25519Key();
    let clock = 0;
    let allocated = 0;
    const port = createNodeSdkPartyLedger({
      ledgerClient: {
        getApiUrl: () => "https://participant.example",
        makeGetRequest: async <T>() => ({ partyDetails: [] }) as T,
        makePostRequest: async <T>() => {
          allocated += 1;
          return { partyId: `p${allocated}::${key.fingerprint}` } as T;
        },
      },
      listCacheMs: 1_000,
      listTimeoutMs: 1_000,
      now: () => clock,
    });
    const allocate = (hint: string) =>
      port.allocate({
        partyId: `${hint}::${key.fingerprint}`,
        partyHint: hint,
        synchronizerId: "sync",
        publicKeyBase64: key.publicKeyBase64,
        publicKeyFingerprint: key.fingerprint,
        multiHashHex: "1220",
        signatureBase64: "c2ln",
        topologyTransactions: ["dA=="],
        submissionId: hint,
      });
    const deleted = vi.spyOn(Map.prototype, "delete");
    try {
      await allocate("p1");
      clock += 2_001;
      await allocate("p2");
      expect(deleted).toHaveBeenCalledWith(`p1::${key.fingerprint}`);
      expect(deleted).not.toHaveBeenCalledWith(`p2::${key.fingerprint}`);
    } finally {
      deleted.mockRestore();
    }
  });

  it("refuses an invalid answer and invalid bounds", async () => {
    const key = await createEd25519Key();
    const { client } = pagedClient([{ partyDetails: "nope" }]);
    await expect(
      createNodeSdkPartyLedger({ ledgerClient: client }).listParties({
        publicKeyBase64: key.publicKeyBase64,
        publicKeyFingerprint: key.fingerprint,
      }),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
    expect(() =>
      createNodeSdkPartyLedger({ ledgerClient: client, listPageSize: 0 }),
    ).toThrowError(/listPageSize/u);
    expect(() =>
      createNodeSdkPartyLedger({ ledgerClient: client, listMaxPages: 1.5 }),
    ).toThrowError(/listMaxPages/u);
    expect(() =>
      createNodeSdkPartyLedger({ ledgerClient: client, listTimeoutMs: 10 }),
    ).toThrowError(/listTimeoutMs/u);
    expect(() =>
      createNodeSdkPartyLedger({ ledgerClient: client, listCacheMs: -1 }),
    ).toThrowError(/listCacheMs/u);
  });
});
