/**
 * Party discovery before onboarding (`listParties`, `listCantonPrivyParties`, the short default hint) and the
 * onboarding `allocate` hook with its typed refusal.
 */
import { CantonProtocolError } from "@fairmint/canton-protocol/party";
import { describe, expect, it, vi } from "vitest";

import {
  PROTOCOL_VERSION,
  CantonPrivyError,
  CantonProviderError,
  suggestCantonPrivyPartyHint,
  type Cip103Account,
  type CantonPrivyTransport,
} from "../../src/index.js";
import {
  createCantonPrivyFetchTransport,
  listCantonPrivyParties,
  onboardCantonPrivyParty,
} from "../../src/browser.js";
import {
  CantonPrivyPartyRefusedError,
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  type CantonPrivyPartyAllocateInput,
} from "../../src/server.js";
import {
  createNodeSdkPartyPort,
  type CantonPrivyNodeSdkLedgerClient,
} from "../../src/node-sdk.js";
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
  backendFor,
  decide,
  NETWORK_ID,
} from "../support/index.js";
import { RPC_PROTOCOL } from "../../src/core/wire.js";
import { bytesToBase64 } from "../../src/core/encoding.js";
import { deriveCantonPrivyPartyId } from "../../src/core/party.js";

type PartyLedger = ReturnType<typeof createTestPartyLedger>;

/** A long hint another tool made: listed and recovered by its own hint, never suggested. */
const TOOL_HINT = "made-by-another-tool-0123456789";
/** The `privy-<16 hex>` hint earlier tools made for a key: an ordinary existing party now. */
const privyHintOf = (key: TestKey) => `privy-${key.fingerprint.slice(4, 20)}`;

function envelope(op: string, account: Cip103Account, params: unknown) {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account,
    params,
  };
}

function accountOf(key: TestKey, partyHint = "alice"): Cip103Account {
  return {
    partyId: `${partyHint}::${key.fingerprint}`,
    publicKeyDer: key.publicKeyDer,
  };
}

/** A caller the server's `authenticate` returns in these suites. */
interface Caller {
  readonly subject: string;
  readonly identity: unknown;
  readonly app?: { readonly tier: string };
}

/** The linked-key check: the claimed key must be a Privy canton embedded wallet linked to the caller's identity. */
async function linkedKeyAccount(
  caller: Caller,
  claimed: Cip103Account,
): Promise<Cip103Account> {
  assertPrivyIdentityLinkedCantonKey({
    verifiedIdentity: caller.identity,
    publicKeyDer: claimed.publicKeyDer,
  });
  return claimed;
}

async function backendWith(
  partyLedger: PartyLedger | null,
  allocate?: (input: CantonPrivyPartyAllocateInput<string>) => Promise<void>,
  onAllocated?: () => void,
) {
  return backendFor<string>({
    networkId: NETWORK_ID,
    audience: AUDIENCE,
    secret: SECRET,
    ledger: createTestLedger(),
    synchronizerId: SYNCHRONIZER,
    ...(partyLedger ? { parties: partyLedger } : {}),
    policy: {
      writes: () => true,
      account: async (_auth, claimed) => claimed,
      commands: decide(() => true),
      party: {
        ...(allocate ? { allocate } : {}),
        ...(onAllocated ? { onAllocated } : {}),
      },
    },
  });
}

type Backend = Awaited<ReturnType<typeof backendWith>>;

function clientFor(backend: Backend, ops: string[] = []): CantonPrivyTransport {
  return createCantonPrivyFetchTransport({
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
    kind: "user" as const,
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
      publicKeyDer: key.publicKeyDer,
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
    expect(deriveCantonPrivyPartyId(key.publicKeyDer, hint)).toBe(
      `nick::${key.fingerprint}`,
    );
  });
});

describe("backend listParties", () => {
  it("lists only the key's parties, sorted, with hostedHere, and never records or looks up when complete", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key();
    const legacy = `${TOOL_HINT}::${key.fingerprint}`;
    const partyLedger = createTestPartyLedger({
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
              partyHint: TOOL_HINT,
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

  it("looks up only the requested hints exactly when the list is incomplete", async () => {
    const key = await createEd25519Key();
    const privyParty = `${privyHintOf(key)}::${key.fingerprint}`;
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      existing: [privyParty, `wallet::${key.fingerprint}`],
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
    // No hint of its own: the privy- party the scan did not show is not looked up.
    expect(response.body).toEqual({
      result: {
        parties: [
          {
            partyId: `wallet::${key.fingerprint}`,
            partyHint: "wallet",
            hostedHere: true,
          },
        ],
        complete: false,
      },
    });
    expect(
      partyLedger.findPartyMock.mock.calls.map(([input]) => input.partyId),
    ).toEqual([`wallet::${key.fingerprint}`, `wallet-2::${key.fingerprint}`]);
  });

  it("is -32601 without onboarding, and refuses bad params as not submitted", async () => {
    const key = await createEd25519Key();
    const noOnboarding = await backendWith(null);
    // Every party operation, the listing included, is -32601 without onboarding.
    for (const op of [
      "listParties",
      "findParty",
      "prepareParty",
      "allocateParty",
    ] as const) {
      expect(
        (await noOnboarding.handle(envelope(op, accountOf(key), {}), "s")).body,
        op,
      ).toMatchObject({ error: { code: -32601 } });
    }

    const backend = await backendWith(createTestPartyLedger());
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
              publicKeyDer: key.publicKeyDer,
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
    const partyLedger = createTestPartyLedger();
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

  it("still looks up the requested hints a complete (possibly cached) list does not show", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger();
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
    expect(
      partyLedger.findPartyMock.mock.calls.map(([input]) => input.partyId),
    ).toEqual([`wallet::${key.fingerprint}`]);
  });

  it("skips a failed exact lookup when the list is complete, instead of failing the listing", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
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

  it("fails the listing when an exact lookup fails and the list is incomplete, as not submitted", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({ list: { complete: false } });
    partyLedger.findPartyMock.mockRejectedValue({ status: 503 });
    const backend = await backendWith(partyLedger);
    expect(
      (
        await backend.handle(
          envelope("listParties", accountOf(key), { hints: ["wallet"] }),
          "s",
        )
      ).body,
    ).toMatchObject({
      error: {
        code: -32603,
        message: expect.stringMatching(
          /^The ledger could not look up the party\./u,
        ),
        data: { submitted: false },
      },
    });
  });

  it("answers a port's canton-protocol INVALID_RESPONSE, thrown or returned, as an invalid answer", async () => {
    const key = await createEd25519Key();
    // Thrown by the list port: passed through discovery as it is.
    const listing = createTestPartyLedger();
    listing.listPartiesMock.mockRejectedValueOnce(
      new CantonProtocolError("INVALID_RESPONSE", "unreadable page"),
    );
    expect(
      (
        await (
          await backendWith(listing)
        ).handle(envelope("listParties", accountOf(key), {}), "s")
      ).body,
    ).toMatchObject({
      error: {
        code: -32603,
        message: "The ledger returned an invalid party list.",
        data: { submitted: false },
      },
    });
    // Thrown by a lookup, even with a complete list (an unreadable answer is never skipped).
    const lookup = createTestPartyLedger();
    lookup.findPartyMock.mockRejectedValueOnce(
      new CantonProtocolError("INVALID_RESPONSE", "unreadable", {
        partyId: `wallet::${key.fingerprint}`,
      }),
    );
    expect(
      (
        await (
          await backendWith(lookup)
        ).handle(
          envelope("listParties", accountOf(key), { hints: ["wallet"] }),
          "s",
        )
      ).body,
    ).toMatchObject({
      error: {
        code: -32603,
        message: "The ledger returned an invalid party lookup.",
        data: { submitted: false },
      },
    });
    // Returned by a lookup.
    const returned = createTestPartyLedger();
    returned.findPartyMock.mockResolvedValueOnce({ exists: "yes" } as never);
    expect(
      (
        await (
          await backendWith(returned)
        ).handle(
          envelope("listParties", accountOf(key), { hints: ["wallet"] }),
          "s",
        )
      ).body,
    ).toMatchObject({
      error: {
        code: -32603,
        message: "The ledger returned an invalid party lookup.",
        data: { submitted: false },
      },
    });
  });

  it("answers a port's canton-protocol ABORTED as a transport failure, and its other codes as the port's failure", async () => {
    const key = await createEd25519Key();
    const aborted = createTestPartyLedger();
    aborted.listPartiesMock.mockRejectedValueOnce(
      new CantonProtocolError("ABORTED", "The party listing was aborted."),
    );
    expect(
      (
        await (
          await backendWith(aborted)
        ).handle(envelope("listParties", accountOf(key), {}), "s")
      ).body,
    ).toMatchObject({
      error: { code: -32603, data: { submitted: false } },
    });
    // Discovery passes only ABORTED and INVALID_RESPONSE through. Any other canton-protocol code a port throws (node-sdk's
    // directory throws CantonProtocolError) is wrapped as the port's failure (LIST_FAILED), and the backend classifies
    // it like any other port error, still not submitted: a port's INVALID_INPUT is never the caller's bad params.
    for (const code of [
      "INVALID_INPUT",
      "LIST_FAILED",
      "LOOKUP_FAILED",
    ] as const) {
      const port = createTestPartyLedger();
      port.listPartiesMock.mockRejectedValueOnce(
        new CantonProtocolError(code, `port ${code}`),
      );
      expect(
        (
          await (
            await backendWith(port)
          ).handle(envelope("listParties", accountOf(key), {}), "s")
        ).body,
        code,
      ).toMatchObject({
        error: {
          code: -32603,
          message: "The ledger could not list the parties.",
          data: { submitted: false },
        },
      });
    }
  });

  it("does not wait on a listParties port that ignores the request's signal", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger();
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
});

describe("listCantonPrivyParties and the default onboarding", () => {
  it("recovers a hosted party an incomplete scan found", async () => {
    const key = await createEd25519Key();
    const walletParty = `wallet::${key.fingerprint}`;
    // Onboarded as wallet while the list was complete; the participant has since outgrown the scan.
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      existing: [walletParty],
    });
    const ops: string[] = [];
    const backend = clientFor(await backendWith(partyLedger), ops);
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), transport: backend }),
    ).resolves.toEqual({
      parties: [
        { partyId: walletParty, partyHint: "wallet", hostedHere: true },
      ],
      complete: false,
      suggestedHint: "wallet-2",
    });
    ops.length = 0;
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        transport: backend,
      }),
    ).resolves.toMatchObject({ partyId: walletParty, outcome: "recovered" });
    // One scan, then the lookup: nothing prepared or signed, no second party for the same key.
    expect(ops).toEqual(["listParties", "findParty"]);
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(wallet.signRawHash).not.toHaveBeenCalled();
    expect([...partyLedger.parties]).toEqual([walletParty]);
  });

  it("refuses a party list that carries anything but parties and complete", async () => {
    const key = await createEd25519Key();
    for (const extra of [{ hintsChecked: false }, { hintsChecked: true }]) {
      const strict: CantonPrivyTransport = {
        call: async () => ({ parties: [], complete: false, ...extra }) as never,
      };
      await expect(
        listCantonPrivyParties({ wallet: walletOf(key), transport: strict }),
      ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
    }
  });

  it("rejects STATE_CONFLICT after exactly two scans when an incomplete list shows no hosted party, creating nothing", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
    });
    const ops: string[] = [];
    const backend = clientFor(await backendWith(partyLedger), ops);
    const wallet = walletOf(key);
    const appConfirm = vi.fn(async () => true);
    const error = await onboardCantonPrivyParty({
      wallet: { ...wallet, appConfirm },
      audience: AUDIENCE,
      transport: backend,
    }).catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "STATE_CONFLICT",
      phase: "state",
      retryable: true,
      message:
        "This participant's party list is incomplete and shows no party of this key: list the parties (listCantonPrivyParties) and pass partyHint.",
    });
    // No key, hint or party ID in the message.
    expect((error as Error).message).not.toContain(key.fingerprint);
    expect(ops).toEqual(["listParties", "listParties"]);
    expect(partyLedger.listPartiesMock).toHaveBeenCalledTimes(2);
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(partyLedger.allocate).not.toHaveBeenCalled();
    expect(appConfirm).not.toHaveBeenCalled();
    expect(wallet.signRawHash).not.toHaveBeenCalled();
    expect(partyLedger.parties.size).toBe(0);
    // The app may still create a party it chose: a party ID exists only once, and the lookup recovers it if it does.
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        transport: backend,
        partyHint: "wallet",
      }),
    ).resolves.toMatchObject({
      partyId: `wallet::${key.fingerprint}`,
      outcome: "created",
    });
  });

  it("creates the suggested hint when the rescan completes the list", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger();
    // The first scan stops early; the second reads the list to the end.
    partyLedger.listPartiesMock.mockResolvedValueOnce({
      parties: [],
      complete: false,
    });
    const ops: string[] = [];
    const backend = clientFor(await backendWith(partyLedger), ops);
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        transport: backend,
      }),
    ).resolves.toMatchObject({
      partyId: `wallet::${key.fingerprint}`,
      outcome: "created",
    });
    expect(ops).toEqual([
      "listParties",
      "listParties",
      "findParty",
      "prepareParty",
      "allocateParty",
    ]);
  });

  it("recovers a hosted party the rescan finds", async () => {
    const key = await createEd25519Key();
    const savings = `savings::${key.fingerprint}`;
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      existing: [savings],
    });
    // The first scan misses it; the second, still incomplete, shows it.
    partyLedger.listPartiesMock.mockResolvedValueOnce({
      parties: [],
      complete: false,
    });
    const ops: string[] = [];
    const backend = clientFor(await backendWith(partyLedger), ops);
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        transport: backend,
      }),
    ).resolves.toMatchObject({ partyId: savings, outcome: "recovered" });
    expect(ops).toEqual(["listParties", "listParties", "findParty"]);
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(wallet.signRawHash).not.toHaveBeenCalled();
  });

  it("returns the found parties and a suggestion unique among them", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      existing: [`nick::${key.fingerprint}`, `wallet::${key.fingerprint}`],
    });
    const backend = clientFor(await backendWith(partyLedger));
    const found = await listCantonPrivyParties({
      wallet: walletOf(key),
      transport: backend,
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
      listCantonPrivyParties({ wallet: walletOf(key), transport: backend }),
    ).resolves.toMatchObject({ suggestedHint: "wallet-2" });
  });

  it("refuses a managed wallet and a backend answer outside the key's namespace", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key();
    await expect(
      listCantonPrivyParties({
        wallet: { ...walletOf(key), kind: "server" } as never,
        transport: clientFor(await backendWith(null)),
      }),
    ).rejects.toMatchObject({ code: "WALLET_KIND_UNSUPPORTED" });
    const lying: CantonPrivyTransport = {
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
      listCantonPrivyParties({ wallet: walletOf(key), transport: lying }),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
  });

  it("fails listing and default onboarding on a backend answering listParties with -32601, 4200 or 4100, not submitted", async () => {
    const key = await createEd25519Key();
    for (const code of [-32601, 4200, 4100]) {
      const partyLedger = createTestPartyLedger({
        existing: [`wallet::${key.fingerprint}`],
      });
      const inner = clientFor(await backendWith(partyLedger));
      const ops: string[] = [];
      const refusing: CantonPrivyTransport = {
        call: async (op, account, params, options) => {
          ops.push(op);
          if (op === "listParties") {
            throw new CantonProviderError(code, "Not offered.");
          }
          return inner.call(op, account, params, options);
        },
      };
      await expect(
        listCantonPrivyParties({ wallet: walletOf(key), transport: refusing }),
        String(code),
      ).rejects.toMatchObject({
        name: "CantonPrivyError",
        rpcCode: code,
        outcome: "not-submitted",
        safeContext: { submitted: false },
      });
      const wallet = walletOf(key);
      await expect(
        onboardCantonPrivyParty({
          wallet,
          audience: AUDIENCE,
          transport: refusing,
        }),
        String(code),
      ).rejects.toMatchObject({
        name: "CantonPrivyError",
        rpcCode: code,
        outcome: "not-submitted",
        safeContext: { submitted: false },
      });
      // Nothing looked up, prepared, approved or signed.
      expect(ops, String(code)).toEqual(["listParties", "listParties"]);
      expect(partyLedger.findPartyMock).not.toHaveBeenCalled();
      expect(partyLedger.generateTopology).not.toHaveBeenCalled();
      expect(wallet.signRawHash).not.toHaveBeenCalled();
    }
  });

  it("never records a party while listing on a server with onAllocated and no writes", async () => {
    const key = await createEd25519Key();
    const legacy = `${TOOL_HINT}::${key.fingerprint}`;
    const onAllocated = vi.fn();
    const writes = vi.fn(() => false);
    for (const complete of [true, false]) {
      const partyLedger = createTestPartyLedger({
        list: { complete },
        existing: [legacy],
      });
      const server = await createCantonPrivyServer({
        ledger: createTestLedger(),
        audience: AUDIENCE,
        networkId: "canton:devnet",
        secret: SECRET,
        synchronizerId: SYNCHRONIZER,
        authenticate: async () => ({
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
        parties: partyLedger,
        policy: {
          writes,
          account: linkedKeyAccount,
          party: { onAllocated },
        },
      });
      const ops: string[] = [];
      const backend = createCantonPrivyFetchTransport({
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
        transport: backend,
      });
      expect(found.parties.map((party) => party.partyId)).toEqual([legacy]);
      expect(ops).toEqual(["listParties"]);
    }
    expect(onAllocated).not.toHaveBeenCalled();
    expect(writes).not.toHaveBeenCalled();
  });

  it("rejects listing and default onboarding with 4100 when resolveAccount refuses listParties, nothing prepared", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger({
      existing: [`wallet::${key.fingerprint}`],
    });
    // A resolveAccount that allows only some ops.
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      ledger: createTestLedger(),
      synchronizerId: SYNCHRONIZER,
      parties: partyLedger,
      policy: {
        writes: () => true,
        account: async (_auth, claimed, context) =>
          ["findParty", "prepareParty", "allocateParty"].includes(context)
            ? claimed
            : null,
        commands: decide(() => true),
        party: {
          allow: () => true,
        },
      },
    });
    const ops: string[] = [];
    const client = clientFor(backend, ops);
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), transport: client }),
    ).rejects.toMatchObject({
      code: "POLICY_DENIED",
      rpcCode: 4100,
      outcome: "not-submitted",
      safeContext: { submitted: false },
    });
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        transport: client,
      }),
    ).rejects.toMatchObject({
      code: "POLICY_DENIED",
      rpcCode: 4100,
      outcome: "not-submitted",
      safeContext: { submitted: false },
    });
    expect(ops).toEqual(["listParties", "listParties"]);
    expect(partyLedger.listPartiesMock).not.toHaveBeenCalled();
    expect(partyLedger.findPartyMock).not.toHaveBeenCalled();
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(wallet.signRawHash).not.toHaveBeenCalled();
  });

  it("suggests only a hint the backend looked up, when an incomplete list shows none of wallet to wallet-4, all taken", async () => {
    const key = await createEd25519Key();
    const taken = ["wallet", "wallet-2", "wallet-3", "wallet-4"].map(
      (hint) => `${hint}::${key.fingerprint}`,
    );
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      existing: taken,
    });
    // The participant's scan stops before any of them: only the exact lookups find them.
    partyLedger.listPartiesMock.mockResolvedValue({
      parties: [],
      complete: false,
    });
    const ops: string[] = [];
    const backend = clientFor(await backendWith(partyLedger), ops);
    const found = await listCantonPrivyParties({
      wallet: walletOf(key),
      transport: backend,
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
        transport: backend,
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
        transport: backend,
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
      list: { complete: false },
      existing: Array.from(
        { length: 16 },
        (_, index) =>
          `${index === 0 ? "wallet" : `wallet-${index + 1}`}::${key.fingerprint}`,
      ),
    });
    // The scan shows none of them: every suggestion is looked up and found taken.
    partyLedger.listPartiesMock.mockResolvedValue({
      parties: [],
      complete: false,
    });
    const backend = clientFor(await backendWith(partyLedger));
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), transport: backend }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    // Default onboarding needs no free hint when it found a hosted party: it recovers it.
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        transport: backend,
      }),
    ).resolves.toMatchObject({
      partyId: `wallet::${key.fingerprint}`,
      outcome: "recovered",
    });
    expect(wallet.signRawHash).not.toHaveBeenCalled();
  });

  it("rejects default onboarding with STATE_CONFLICT when no hint is free and no party is hosted here", async () => {
    const key = await createEd25519Key();
    // Every suggestion names a party of the key that this participant does not host.
    const elsewhere = Array.from(
      { length: 16 },
      (_, index) =>
        `${index === 0 ? "wallet" : `wallet-${index + 1}`}::${key.fingerprint}`,
    );
    const partyLedger = createTestPartyLedger({
      list: { complete: false },
      notHosted: elsewhere,
    });
    const ops: string[] = [];
    const backend = clientFor(await backendWith(partyLedger), ops);
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), transport: backend }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    ops.length = 0;
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        transport: backend,
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT", retryable: true });
    // Two scans of four batches each; nothing looked up, prepared or signed.
    expect(ops).toEqual(Array.from({ length: 8 }, () => "listParties"));
    expect(partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(wallet.signRawHash).not.toHaveBeenCalled();
  });

  it("recovers the first hosted party by hint by default, without signing", async () => {
    const key = await createEd25519Key();
    // A privy-<16 hex> party earlier tools made has no preference: the first by hint wins.
    const privyParty = `${privyHintOf(key)}::${key.fingerprint}`;
    const partyLedger = createTestPartyLedger({
      existing: [privyParty, `aaa::${key.fingerprint}`],
    });
    const ops: string[] = [];
    const wallet = walletOf(key);
    await expect(
      onboardCantonPrivyParty({
        wallet,
        audience: AUDIENCE,
        transport: clientFor(await backendWith(partyLedger), ops),
      }),
    ).resolves.toMatchObject({
      partyId: `aaa::${key.fingerprint}`,
      outcome: "recovered",
    });
    expect(ops).toEqual(["listParties", "findParty"]);
    expect(wallet.signRawHash).not.toHaveBeenCalled();
  });

  it("recovers another hosted party, and creates a short new one when only unhosted parties exist", async () => {
    const key = await createEd25519Key();
    const hosted = createTestPartyLedger({
      existing: [`savings::${key.fingerprint}`],
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        transport: clientFor(await backendWith(hosted)),
      }),
    ).resolves.toMatchObject({
      partyId: `savings::${key.fingerprint}`,
      outcome: "recovered",
    });

    const unhosted = createTestPartyLedger({
      notHosted: [`nick::${key.fingerprint}`],
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        transport: clientFor(await backendWith(unhosted)),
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
      existing: [`wallet::${key.fingerprint}`],
    });
    const backend = clientFor(await backendWith(partyLedger));
    const { suggestedHint } = await listCantonPrivyParties({
      wallet: walletOf(key),
      transport: backend,
    });
    await expect(
      onboardCantonPrivyParty({
        wallet: walletOf(key),
        audience: AUDIENCE,
        transport: backend,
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
    const partyLedger = createTestPartyLedger();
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
      caller: "session",
      partyId: `alice::${key.fingerprint}`,
      partyHint: "alice",
      account: { partyId: `alice::${key.fingerprint}` },
    });
    expect(order).toEqual(["lock", "persist:created", "onAllocated"]);
  });

  it("answers a refusal before allocate() as Party not allowed, not submitted", async () => {
    const key = await createEd25519Key();
    const partyLedger = createTestPartyLedger();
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
    const partyLedger = createTestPartyLedger();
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
      transport: clientFor(backend),
      partyHint: "alice",
    }).catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(CantonPrivyError);
    expect(refused).toMatchObject({
      code: "POLICY_DENIED",
      rpcCode: -32000,
      category: "not-allowed",
      reason,
    });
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
    const backend = await backendWith(createTestPartyLedger(), async () => {
      throw new CantonPrivyPartyRefusedError("x", { reason: "a\nb" });
    });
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
    const partyLedger = createTestPartyLedger();
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      ledger: createTestLedger(),
      synchronizerId: SYNCHRONIZER,
      parties: partyLedger,
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        commands: decide(() => true),
        party: {
          allow: () => {
            throw new CantonPrivyPartyRefusedError("held", {
              reason: "stored-elsewhere",
            });
          },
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
      const partyLedger = createTestPartyLedger();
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
      const partyLedger = createTestPartyLedger();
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
    const partyLedger = createTestPartyLedger();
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
    const partyLedger = createTestPartyLedger();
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
      createTestPartyLedger(),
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
    const partyLedger = createTestPartyLedger();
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
    const partyLedger = createTestPartyLedger();
    const hook = vi.fn(async (input: CantonPrivyPartyAllocateInput<Caller>) => {
      if (input.caller.app?.tier !== "gold") {
        throw new CantonPrivyPartyRefusedError();
      }
      await input.allocate();
    });
    const writes = vi.fn(() => true);
    const server = await createCantonPrivyServer<Caller>({
      ledger: createTestLedger(),
      audience: AUDIENCE,
      networkId: "canton:devnet",
      secret: SECRET,
      synchronizerId: SYNCHRONIZER,
      authenticate: async () => ({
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
      parties: partyLedger,
      policy: { writes, account: linkedKeyAccount, party: { allocate: hook } },
    });
    const backend = createCantonPrivyFetchTransport({
      url: "https://app.example/api/canton",
      fetch: async (url, init) => server.handle(new Request(url, init)),
    });
    await expect(
      listCantonPrivyParties({ wallet: walletOf(key), transport: backend }),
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
        transport: backend,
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

describe("createNodeSdkPartyPort listParties", () => {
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
    const port = createNodeSdkPartyPort({
      ledgerClient: client,
      identityProviderId: "idp",
      listPageSize: 2,
    });
    await expect(
      port.listParties({
        publicKeyDer: key.publicKeyDer,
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
      publicKeyDer: key.publicKeyDer,
      publicKeyFingerprint: key.fingerprint,
    };
    const byPages = await createNodeSdkPartyPort({
      ledgerClient: endless,
      listMaxPages: 3,
    }).listParties(input);
    expect(byPages.complete).toBe(false);
    expect(byPages.parties).toHaveLength(3);

    let clock = 0;
    const byTime = createNodeSdkPartyPort({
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
      publicKeyDer: key.publicKeyDer,
      publicKeyFingerprint: key.fingerprint,
    };
    const port = createNodeSdkPartyPort({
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

    const slow = createNodeSdkPartyPort({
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
    const port = createNodeSdkPartyPort({
      ledgerClient: {
        ...client,
        makePostRequest: async <T>() =>
          ({ partyId: `new::${key.fingerprint}` }) as T,
      },
      now: () => clock,
    });
    const inputOf = (k: TestKey) => ({
      publicKeyDer: k.publicKeyDer,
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
      publicKeyDer: key.publicKeyDer,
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

  it("never caches an incomplete scan: callers sharing it get it, and the next listParties reaches the participant", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key();
    const gets: string[] = [];
    let release: () => void = () => undefined;
    let gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let token = 0;
    // An endless party store: listMaxPages stops every scan, so each answer is complete: false.
    const port = createNodeSdkPartyPort({
      ledgerClient: {
        getApiUrl: () => "https://participant.example",
        makeGetRequest: async <T>(url: string) => {
          gets.push(url);
          await gate;
          token += 1;
          return {
            partyDetails: [
              { party: `p${token}::${key.fingerprint}`, isLocal: true },
            ],
            nextPageToken: `t${token}`,
          } as T;
        },
        makePostRequest: async <T>() =>
          ({ partyId: `new::${key.fingerprint}` }) as T,
      },
      listMaxPages: 1,
      now: () => 1_000,
    });
    const inputOf = (k: TestKey) => ({
      publicKeyDer: k.publicKeyDer,
      publicKeyFingerprint: k.fingerprint,
    });
    // Concurrent callers share the scan in flight.
    const shared = Promise.all([
      port.listParties(inputOf(key)),
      port.listParties(inputOf(other)),
    ]);
    release();
    const [mine, theirs] = await shared;
    expect(mine).toEqual({
      parties: [{ partyId: `p1::${key.fingerprint}`, hostedHere: true }],
      complete: false,
    });
    expect(theirs).toEqual({ parties: [], complete: false });
    expect(gets).toHaveLength(1);
    // A party allocated here is still listed by the scans that follow.
    await port.allocate({
      partyId: `new::${key.fingerprint}`,
      partyHint: "new",
      synchronizerId: "sync",
      publicKeyDer: key.publicKeyDer,
      publicKeyFingerprint: key.fingerprint,
      multiHashHex: "1220",
      signatureBase64: "c2ln",
      topologyTransactions: ["dA=="],
      submissionId: "s",
    });
    // The clock has not moved, well within listCacheMs: the next call scans again, and so does the one after it.
    await expect(port.listParties(inputOf(key))).resolves.toEqual({
      parties: [
        { partyId: `new::${key.fingerprint}`, hostedHere: true },
        { partyId: `p2::${key.fingerprint}`, hostedHere: true },
      ],
      complete: false,
    });
    expect(gets).toHaveLength(2);
    // That scan was incomplete too, so its directory was replaced again: the party allocated here is still listed.
    await expect(port.listParties(inputOf(key))).resolves.toMatchObject({
      parties: expect.arrayContaining([
        { partyId: `new::${key.fingerprint}`, hostedHere: true },
      ]),
      complete: false,
    });
    expect(gets).toHaveLength(3);

    // A scan a caller stopped waiting for is not reused either, even if it finishes incomplete.
    gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const controller = new AbortController();
    const waiting = port.listParties({
      ...inputOf(key),
      signal: controller.signal,
    });
    await vi.waitFor(() => expect(gets).toHaveLength(4));
    controller.abort();
    await expect(waiting).rejects.toMatchObject({ code: "TRANSPORT_FAILED" });
    release();
    await new Promise((resolve) => setTimeout(resolve, 0));
    await port.listParties(inputOf(key));
    expect(gets).toHaveLength(5);
  });

  it("answers the listParties after an incomplete scan (onboarding's rescan) from a new scan, and caches a complete one", async () => {
    const key = await createEd25519Key();
    const gets: string[] = [];
    const port = createNodeSdkPartyPort({
      ledgerClient: {
        getApiUrl: () => "https://participant.example",
        makeGetRequest: async <T>(url: string) => {
          gets.push(url);
          // The first scan stops at listMaxPages; the rescan reads the whole (empty) store.
          return (
            gets.length === 1
              ? { partyDetails: [], nextPageToken: "more" }
              : { partyDetails: [], nextPageToken: "" }
          ) as T;
        },
        makePostRequest: async <T>() => ({}) as T,
      },
      listMaxPages: 1,
    });
    const input = {
      publicKeyDer: key.publicKeyDer,
      publicKeyFingerprint: key.fingerprint,
    };
    await expect(port.listParties(input)).resolves.toEqual({
      parties: [],
      complete: false,
    });
    await expect(port.listParties(input)).resolves.toEqual({
      parties: [],
      complete: true,
    });
    expect(gets).toHaveLength(2);
    // A complete scan is cached as before.
    await port.listParties(input);
    expect(gets).toHaveLength(2);
  });

  it("lists a party it allocated even when a later scan's pages do not hold it yet", async () => {
    const key = await createEd25519Key();
    let clock = 0;
    const port = createNodeSdkPartyPort({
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
      publicKeyDer: key.publicKeyDer,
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
        publicKeyDer: key.publicKeyDer,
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
    const port = createNodeSdkPartyPort({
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
        publicKeyDer: key.publicKeyDer,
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
      createNodeSdkPartyPort({ ledgerClient: client }).listParties({
        publicKeyDer: key.publicKeyDer,
        publicKeyFingerprint: key.fingerprint,
      }),
    ).rejects.toMatchObject({ code: "TRANSPORT_INVALID_RESPONSE" });
    expect(() =>
      createNodeSdkPartyPort({ ledgerClient: client, listPageSize: 0 }),
    ).toThrowError(/listPageSize/u);
    expect(() =>
      createNodeSdkPartyPort({ ledgerClient: client, listMaxPages: 1.5 }),
    ).toThrowError(/listMaxPages/u);
    expect(() =>
      createNodeSdkPartyPort({ ledgerClient: client, listTimeoutMs: 10 }),
    ).toThrowError(/listTimeoutMs/u);
    expect(() =>
      createNodeSdkPartyPort({ ledgerClient: client, listCacheMs: -1 }),
    ).toThrowError(/listCacheMs/u);
  });
});
