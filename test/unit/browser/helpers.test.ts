/**
 * The app-facing helpers: party hints and party choices (root), `userWallet` (browser), decline detection, approval lines, refusal reasons and the fetch client's deadline. Several cases are
 * ported from apiv2's Canton Wallet playground model tests, which these helpers replace.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  CIP103_ERROR_CODES,
  CantonProviderError,
  CantonPrivyError,
  describeCantonPrivySigningIntent,
  isCantonPrivyUserRejection,
  type Cip103Account,
} from "../../../src/index.js";
import {
  createCantonPrivyProvider,
  createCantonPrivyFetchTransport,
  userWallet,
} from "../../../src/browser.js";
import {
  createEd25519Key,
  privyCantonWallet,
  signRawHashWith,
} from "../../support/index.js";
import { MAX_NEW_PARTY_HINT_LENGTH } from "../../../src/internal/party-hints.js";
import {
  cantonPrivyCreatePartyBlocker,
  cantonPrivyPartyChoices,
  preferredCantonPrivyParty,
  validateCantonPrivyPartyHint,
} from "../../../src/browser.js";

const FP = `1220${"ab".repeat(32)}`;
const OTHER_FP = `1220${"cd".repeat(32)}`;
const wallet = {
  partyId: `wallet::${FP}`,
  partyHint: "wallet",
  hostedHere: true,
};
const stored = {
  partyId: `privy-0123456789abcdef::${FP}`,
  partyHint: "privy-0123456789abcdef",
  hostedHere: true,
};
const elsewhere = {
  partyId: `away::${FP}`,
  partyHint: "away",
  hostedHere: false,
};

describe("validateCantonPrivyPartyHint", () => {
  it("accepts a short new name as given, and refuses one with surrounding whitespace (never trimmed)", () => {
    expect(validateCantonPrivyPartyHint("wallet-2")).toBeNull();
    expect(validateCantonPrivyPartyHint("My_Party")).toBeNull();
    expect(validateCantonPrivyPartyHint(" My_Party ")).toBe("charset");
    expect(
      validateCantonPrivyPartyHint("x".repeat(MAX_NEW_PARTY_HINT_LENGTH)),
    ).toBeNull();
  });

  it("answers a code for each refusal", () => {
    expect(validateCantonPrivyPartyHint(" ")).toBe("empty");
    expect(validateCantonPrivyPartyHint("")).toBe("empty");
    expect(validateCantonPrivyPartyHint("x".repeat(41))).toBe("too-long");
    expect(validateCantonPrivyPartyHint("a::b")).toBe("charset");
    expect(validateCantonPrivyPartyHint("-lead")).toBe("charset");
    expect(validateCantonPrivyPartyHint("_lead")).toBe("charset");
    expect(validateCantonPrivyPartyHint("has space")).toBe("charset");
    expect(validateCantonPrivyPartyHint("ünï")).toBe("charset");
    expect(validateCantonPrivyPartyHint("wallet", ["wallet", "x"])).toBe(
      "taken",
    );
    expect(validateCantonPrivyPartyHint(" wallet ", ["wallet"])).toBe(
      "charset",
    );
  });
});

describe("party choices", () => {
  it("marks the party in use, the app's stored one, and one that cannot sign here", () => {
    const rows = cantonPrivyPartyChoices({
      parties: [stored, wallet, elsewhere],
      publicKeyFingerprint: FP,
      currentPartyId: wallet.partyId,
      partyPolicy: { storedPartyId: stored.partyId },
    });
    expect(
      rows.map((row) => [
        row.partyHint,
        row.current,
        row.stored,
        row.listed,
        row.blocker,
      ]),
    ).toEqual([
      ["privy-0123456789abcdef", false, true, true, null],
      ["wallet", true, false, true, null],
      ["away", false, false, true, "not-hosted"],
    ]);
  });

  it("adds the stored party when a list cut short left it out, and prefers it", () => {
    const rows = cantonPrivyPartyChoices({
      parties: [wallet],
      publicKeyFingerprint: FP,
      partyPolicy: { storedPartyId: stored.partyId },
    });
    expect(
      rows.map((row) => [row.partyHint, row.stored, row.listed, row.blocker]),
    ).toEqual([
      ["wallet", false, true, null],
      ["privy-0123456789abcdef", true, false, null],
    ]);
    expect(
      preferredCantonPrivyParty({
        parties: [wallet],
        publicKeyFingerprint: FP,
        rememberedHint: "wallet",
        partyPolicy: { storedPartyId: stored.partyId },
      }),
    ).toEqual({
      partyId: stored.partyId,
      partyHint: stored.partyHint,
      hostedHere: true,
    });
  });

  it("ignores a stored party of another key, or one that is not a party id", () => {
    for (const storedPartyId of [
      `legacy::${OTHER_FP}`,
      "not-a-party",
      `::${FP}`,
    ]) {
      const rows = cantonPrivyPartyChoices({
        parties: [wallet],
        publicKeyFingerprint: FP,
        partyPolicy: { storedPartyId },
      });
      expect(rows).toHaveLength(1);
      expect(rows[0]?.stored).toBe(false);
      expect(
        preferredCantonPrivyParty({
          parties: [wallet],
          publicKeyFingerprint: FP,
          partyPolicy: { storedPartyId },
        }),
      ).toBeNull();
    }
  });

  it("recovers on its own the stored party first, else the remembered one, when hosted here", () => {
    const pick = (
      parties: readonly (typeof wallet)[],
      rememberedHint: string | null,
      storedPartyId: string | null,
    ) =>
      preferredCantonPrivyParty({
        parties,
        publicKeyFingerprint: FP,
        rememberedHint,
        partyPolicy: { storedPartyId },
      });
    expect(pick([stored, wallet], "wallet", stored.partyId)).toBe(stored);
    expect(pick([stored, wallet], "wallet", null)).toBe(wallet);
    expect(pick([stored, wallet], null, stored.partyId)).toBe(stored);
    expect(pick([elsewhere], "away", elsewhere.partyId)).toBeNull();
    expect(pick([stored, wallet], null, null)).toBeNull();
    expect(
      preferredCantonPrivyParty({
        parties: [stored, wallet],
        publicKeyFingerprint: FP,
      }),
    ).toBeNull();
  });

  it("says why Create waits; a stored party alone does not block another", () => {
    const choices = cantonPrivyPartyChoices({
      parties: [stored, wallet],
      publicKeyFingerprint: FP,
      partyPolicy: { storedPartyId: stored.partyId },
    });
    const base = { hint: "wallet-2", choices };
    expect(cantonPrivyCreatePartyBlocker(base)).toBeNull();
    expect(
      cantonPrivyCreatePartyBlocker({
        ...base,
        partyPolicy: { storedPartyId: stored.partyId },
      }),
    ).toBeNull();
    expect(cantonPrivyCreatePartyBlocker({ ...base, hint: "wallet" })).toBe(
      "taken",
    );
    expect(cantonPrivyCreatePartyBlocker({ ...base, hint: " " })).toBe("empty");
    // The app could not store a new party: its blocker wins, and the app shows its own words.
    expect(
      cantonPrivyCreatePartyBlocker({
        ...base,
        hint: "a::b",
        partyPolicy: { choiceBlocker: "stored for another network" },
      }),
    ).toBe("policy");
    expect(
      cantonPrivyCreatePartyBlocker({
        ...base,
        partyPolicy: { choiceBlocker: "" },
      }),
    ).toBe(null);
  });
});

describe("isCantonPrivyUserRejection", () => {
  it("recognizes the provider's 4001 and onboarding's USER_REJECTED", () => {
    expect(
      isCantonPrivyUserRejection(
        new CantonProviderError(CIP103_ERROR_CODES.userRejected, "declined"),
      ),
    ).toBe(true);
    expect(
      isCantonPrivyUserRejection(
        new CantonPrivyError("USER_REJECTED", "browser-sign", "no"),
      ),
    ).toBe(true);
    // An EIP-1193-style 4001 on a plain error or object.
    expect(
      isCantonPrivyUserRejection(
        Object.assign(new Error("User rejected the request."), { code: 4001 }),
      ),
    ).toBe(true);
    expect(isCantonPrivyUserRejection({ code: 4001 })).toBe(true);
  });

  it("treats everything else as a failure", () => {
    // A server wallet's policy denial is its own code, never 4001.
    expect(
      isCantonPrivyUserRejection(
        new CantonProviderError(-32000, "denied", {
          category: "not-allowed",
          backendCode: "MANAGED_POLICY_DENIED",
        }),
      ),
    ).toBe(false);
    expect(
      isCantonPrivyUserRejection(
        new CantonPrivyError("MANAGED_POLICY_DENIED", "policy", "denied"),
      ),
    ).toBe(false);
    expect(
      isCantonPrivyUserRejection(
        new CantonPrivyError("SIGNING_ABORTED", "browser-sign", "x"),
      ),
    ).toBe(false);
    expect(
      isCantonPrivyUserRejection(new Error("Declined in this page's dialog")),
    ).toBe(false);
    expect(
      isCantonPrivyUserRejection(Object.assign(new Error("x"), { code: 4100 })),
    ).toBe(false);
    expect(
      isCantonPrivyUserRejection(
        Object.assign(new Error("x"), { code: "4001" }),
      ),
    ).toBe(false);
    expect(isCantonPrivyUserRejection(new Error("boom"))).toBe(false);
    expect(isCantonPrivyUserRejection("declined")).toBe(false);
    expect(isCantonPrivyUserRejection(null)).toBe(false);
    expect(isCantonPrivyUserRejection(undefined)).toBe(false);
  });
});

describe("CantonProviderError reason", () => {
  it("surfaces a valid data.reason as reason", () => {
    const error = new CantonProviderError(-32000, "Party not allowed.", {
      category: "not-allowed",
      reason: "stored-party-referenced",
    });
    expect(error.reason).toBe("stored-party-referenced");
    expect(error.data).toEqual({
      category: "not-allowed",
      reason: "stored-party-referenced",
    });
    for (const reason of [undefined, 42, "", "a\nb", "x".repeat(301)]) {
      expect(
        new CantonProviderError(-32000, "x", { reason }).reason,
      ).toBeUndefined();
    }
    expect(new CantonProviderError(-32000, "x").reason).toBeUndefined();
  });
});

describe("describeCantonPrivySigningIntent lines", () => {
  it("gives the details as [label, value] pairs, in order", () => {
    const described = describeCantonPrivySigningIntent({
      kind: "message",
      partyId: `alice::${FP}`,
      message: "hello",
    });
    expect(described.lines).toEqual(
      described.details.map(({ label, value }) => [label, value]),
    );
    expect(described.lines[0]).toEqual(["Action", "Sign a message"]);
    expect(described.lines).toContainEqual(["Message", "hello"]);
    expect(Object.isFrozen(described.lines)).toBe(true);
  });
});

describe("browser wallet helpers", () => {
  const embedded = {
    type: "wallet",
    address: `1220${"01".repeat(32)}`,
    walletClientType: "privy",
    chainType: "canton",
    publicKey: `00${"02".repeat(32)}`,
  };
  const bare = { address: `1220${"03".repeat(32)}` };
  const solana = { ...embedded, address: "solana", chainType: "solana" };
  const external = { ...embedded, address: "ext", walletClientType: "phantom" };

  const signRawHash = vi.fn(async () => ({ signature: "0x" as const }));
  const confirm = vi.fn(async () => true);
  const others = [
    {
      type: "wallet",
      walletClientType: "privy",
      chainType: "solana",
      address: "s",
    },
    {
      type: "wallet",
      walletClientType: "privy",
      chainType: "ethereum",
      address: "e",
    },
    {
      type: "wallet",
      walletClientType: "phantom",
      chainType: "canton",
      address: "p",
    },
    { type: "email" },
  ];

  it("userWallet finds the user's Privy canton embedded wallet and keeps its walletId", () => {
    const withId = { ...embedded, id: "wallet-1" };
    const built = userWallet({
      user: { linkedAccounts: [...others, withId] },
      signRawHash,
      confirm,
    });
    expect(built).toEqual({
      kind: "user",
      privyWallet: withId,
      walletId: "wallet-1",
      signRawHash,
      appConfirm: confirm,
    });
    expect(Object.isFrozen(built)).toBe(true);
    // Privy gave no id: walletId is null, never derived.
    expect(
      userWallet({ user: { linkedAccounts: [embedded] }, signRawHash, confirm })
        .walletId,
    ).toBeNull();
  });

  it("userWallet picks the wallet at `address`, else the first one Privy lists", () => {
    const second = { ...embedded, address: `1220${"04".repeat(32)}` };
    const user = { linkedAccounts: [embedded, second] };
    expect(userWallet({ user, signRawHash, confirm }).privyWallet.address).toBe(
      embedded.address,
    );
    expect(
      userWallet({ user, signRawHash, confirm, address: second.address })
        .privyWallet.address,
    ).toBe(second.address);
  });

  it("userWallet reads @privy-io/expo's snake_case linked accounts", () => {
    const account = {
      type: "wallet",
      id: "wallet-2",
      address: embedded.address,
      chain_type: "canton",
      wallet_client_type: "privy",
      public_key: embedded.publicKey,
    };
    const built = userWallet({
      user: { linked_accounts: [account] },
      signRawHash,
      confirm,
      signingTimeoutMs: 30_000,
    });
    expect(built.privyWallet).toEqual({
      address: embedded.address,
      chainType: "canton",
      walletClientType: "privy",
      publicKey: embedded.publicKey,
      id: "wallet-2",
    });
    expect(built.walletId).toBe("wallet-2");
    expect(built.signingTimeoutMs).toBe(30_000);
    // The same account always gives the same object.
    expect(
      userWallet({ user: { linked_accounts: [account] }, signRawHash, confirm })
        .privyWallet,
    ).toBe(built.privyWallet);
  });

  it("userWallet throws NO_CANTON_WALLET when the user has none (or none at `address`)", () => {
    for (const user of [
      { linkedAccounts: others },
      { linkedAccounts: null },
      {},
      null,
      undefined,
    ]) {
      expect(() => userWallet({ user, signRawHash, confirm })).toThrow(
        expect.objectContaining({
          code: "NO_CANTON_WALLET",
          phase: "wallet",
          category: "identity",
        }),
      );
    }
    expect(() =>
      userWallet({
        user: { linkedAccounts: [embedded] },
        signRawHash,
        confirm,
        address: bare.address,
      }),
    ).toThrow(expect.objectContaining({ code: "NO_CANTON_WALLET" }));
    expect(() => userWallet(null as never)).toThrow(
      expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }),
    );
  });

  it("builds a provider only for a canton wallet whose address is its key's fingerprint", async () => {
    const key = await createEd25519Key();
    const other = await createEd25519Key();
    const build = (privyWallet: Record<string, unknown>) =>
      createCantonPrivyProvider({
        audience: "app.example",
        partyId: key.partyId,
        networkId: "canton:devnet",
        transport: { call: vi.fn() } as never,
        wallet: {
          kind: "user",
          privyWallet: { ...privyCantonWallet(key), ...privyWallet } as never,
          signRawHash: signRawHashWith(key),
          appConfirm: async () => true,
        },
      });
    await expect(build({})).resolves.toBeDefined();
    await expect(build({ chainType: "solana" })).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    await expect(
      build({ publicKey: other.privyPublicKey }),
    ).rejects.toMatchObject({ code: "WALLET_PUBLIC_KEY_MISMATCH" });
    await expect(build({ address: other.address })).rejects.toMatchObject({
      code: "WALLET_PUBLIC_KEY_MISMATCH",
    });
  });
});

describe("createCantonPrivyFetchTransport deadline and signal", () => {
  const account: Cip103Account = {
    partyId: `alice::${FP}`,
    publicKeyDer: "AAAA",
  };

  afterEach(() => {
    vi.useRealTimers();
  });

  /** A fetch that never answers until its signal aborts. */
  const hangingFetch = vi.fn(
    (_url: string | URL | Request, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new DOMException("aborted", "AbortError"));
        });
      }),
  );

  it("aborts a call that runs out of time, as a timeout (outcome unknown)", async () => {
    vi.useFakeTimers();
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: hangingFetch as typeof fetch,
      timeoutMs: 1_000,
    });
    const call = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(1_000);
    const error = await call;
    expect(error).toBeInstanceOf(CantonProviderError);
    expect(error).toMatchObject({
      code: CIP103_ERROR_CODES.internalError,
      data: { transport: "timeout" },
    });
    expect((error as CantonProviderError).data).not.toHaveProperty("submitted");
  });

  it("times out a fetch that ignores its signal and never resolves", async () => {
    vi.useFakeTimers();
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: (() => new Promise<Response>(() => undefined)) as typeof fetch,
      timeoutMs: 1_000,
    });
    const call = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(1_000);
    await expect(call).resolves.toMatchObject({
      code: CIP103_ERROR_CODES.internalError,
      data: { transport: "timeout" },
    });
  });

  it("times out a response body read that ignores the signal", async () => {
    vi.useFakeTimers();
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: (async () =>
        ({
          ok: true,
          status: 200,
          json: () => new Promise<unknown>(() => undefined),
        }) as unknown as Response) as typeof fetch,
      timeoutMs: 1_000,
    });
    const call = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(1_000);
    await expect(call).resolves.toMatchObject({
      code: CIP103_ERROR_CODES.internalError,
      data: { transport: "timeout" },
    });
  });

  it("the client's signal rejects a call whose fetch ignores the signal", async () => {
    const controller = new AbortController();
    const fetchSpy = vi.fn(() => new Promise<Response>(() => undefined));
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: fetchSpy as unknown as typeof fetch,
      signal: controller.signal,
    });
    const inFlight = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });
    controller.abort();
    await expect(inFlight).resolves.toMatchObject({
      code: CIP103_ERROR_CODES.internalError,
      data: { transport: "network" },
    });
  });

  it("the client's signal rejects a call whose body read ignores the signal", async () => {
    const controller = new AbortController();
    let bodyRead = false;
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: (async () =>
        ({
          ok: true,
          status: 200,
          json: () => {
            bodyRead = true;
            return new Promise<unknown>(() => undefined);
          },
        }) as unknown as Response) as typeof fetch,
      signal: controller.signal,
    });
    const inFlight = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.waitFor(() => {
      expect(bodyRead).toBe(true);
    });
    controller.abort();
    await expect(inFlight).resolves.toMatchObject({
      code: CIP103_ERROR_CODES.internalError,
      data: { transport: "network" },
    });
  });

  it("answers within the deadline as usual, and clears its timer", async () => {
    vi.useFakeTimers();
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: (async () =>
        new Response(JSON.stringify({ result: { ok: true } }), {
          status: 200,
        })) as typeof fetch,
      timeoutMs: 1_000,
    });
    await expect(
      client.call("ledgerApi", account, {} as never, {}),
    ).resolves.toEqual({
      ok: true,
    });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("the client's signal aborts a call in flight and refuses one not yet sent", async () => {
    const controller = new AbortController();
    const fetchSpy = vi.fn(hangingFetch);
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: fetchSpy as typeof fetch,
      signal: controller.signal,
    });
    const inFlight = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });
    controller.abort();
    await expect(inFlight).resolves.toMatchObject({
      code: CIP103_ERROR_CODES.internalError,
      data: { transport: "network" },
    });
    // Aborted before dispatch: nothing is sent.
    await expect(
      client.call("ledgerApi", account, {} as never, {}),
    ).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
    });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("accepts the largest timer delay", () => {
    expect(() =>
      createCantonPrivyFetchTransport({
        url: "/api/canton",
        timeoutMs: 2_147_483_647,
      }),
    ).not.toThrow();
  });

  it("an abort while getHeaders is pending rejects the call as not submitted, and a pre-aborted client never calls getHeaders", async () => {
    const controller = new AbortController();
    const fetchSpy = vi.fn(hangingFetch);
    const getHeaders = vi.fn(
      () => new Promise<Record<string, string>>(() => {}),
    );
    const client = createCantonPrivyFetchTransport({
      url: "/api/canton",
      fetch: fetchSpy as typeof fetch,
      getHeaders,
      signal: controller.signal,
    });
    const pending = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.waitFor(() => {
      expect(getHeaders).toHaveBeenCalledTimes(1);
    });
    controller.abort();
    await expect(pending).resolves.toMatchObject({ code: "SIGNING_ABORTED" });
    await expect(
      client.call("ledgerApi", account, {} as never, {}),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(getHeaders).toHaveBeenCalledTimes(1);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("refuses an invalid timeout", () => {
    for (const timeoutMs of [
      0,
      -1,
      1.5,
      Number.NaN,
      2_147_483_648,
      30 * 86_400_000,
    ]) {
      expect(() =>
        createCantonPrivyFetchTransport({ url: "/api/canton", timeoutMs }),
      ).toThrow(/timeoutMs/u);
    }
  });
});
