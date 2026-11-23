/**
 * The app-facing helpers of rc.8: party hints and party choices (root), wallet selection and the approval switch
 * (browser), decline detection, approval lines, refusal reasons and the fetch client's deadline. Several cases are
 * ported from apiv2's Canton Wallet playground model tests, which these helpers replace.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  CANTON_PRIVY_CIP103_ERROR_CODES,
  CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH,
  CantonPrivyCip103Error,
  CantonPrivyError,
  cantonPrivyCreatePartyBlocker,
  cantonPrivyPartyChoices,
  describeCantonPrivySigningIntent,
  isCantonPrivyUserRejection,
  preferredCantonPrivyParty,
  validateCantonPrivyPartyHint,
  type CantonPrivyCip103Account,
} from "../src/index.js";
import {
  cantonPrivyApprovalState,
  createCantonPrivyCip103Provider,
  createCantonPrivyFetchClient,
  createCantonPrivyUserSignedWallet,
  hasLinkedSolanaEmbeddedWallet,
  pickPrivySolanaWallet,
} from "../src/browser.js";
import { createEd25519Key } from "./support.js";

const FP = `1220${"ab".repeat(32)}`;
const OTHER_FP = `1220${"cd".repeat(32)}`;
const wallet = {
  partyId: `wallet::${FP}`,
  partyHint: "wallet",
  hostedHere: true,
};
const legacy = {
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
  it("accepts a short new name, trimmed", () => {
    expect(validateCantonPrivyPartyHint("wallet-2")).toBeNull();
    expect(validateCantonPrivyPartyHint(" My_Party ")).toBeNull();
    expect(
      validateCantonPrivyPartyHint(
        "x".repeat(CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH),
      ),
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
    expect(validateCantonPrivyPartyHint(" wallet ", ["wallet"])).toBe("taken");
  });
});

describe("party choices", () => {
  it("marks the party in use, the app's stored one, and one that cannot sign here", () => {
    const rows = cantonPrivyPartyChoices({
      parties: [legacy, wallet, elsewhere],
      publicKeyFingerprint: FP,
      currentPartyId: wallet.partyId,
      partyPolicy: { storedPartyId: legacy.partyId },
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
      partyPolicy: { storedPartyId: legacy.partyId },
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
        partyPolicy: { storedPartyId: legacy.partyId },
      }),
    ).toEqual({
      partyId: legacy.partyId,
      partyHint: legacy.partyHint,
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
    expect(pick([legacy, wallet], "wallet", legacy.partyId)).toBe(legacy);
    expect(pick([legacy, wallet], "wallet", null)).toBe(wallet);
    expect(pick([legacy, wallet], null, legacy.partyId)).toBe(legacy);
    expect(pick([elsewhere], "away", elsewhere.partyId)).toBeNull();
    expect(pick([legacy, wallet], null, null)).toBeNull();
    expect(
      preferredCantonPrivyParty({
        parties: [legacy, wallet],
        publicKeyFingerprint: FP,
      }),
    ).toBeNull();
  });

  it("says why Create waits; a stored party alone does not block another", () => {
    const choices = cantonPrivyPartyChoices({
      parties: [legacy, wallet],
      publicKeyFingerprint: FP,
      partyPolicy: { storedPartyId: legacy.partyId },
    });
    const base = { hint: "wallet-2", choices };
    expect(cantonPrivyCreatePartyBlocker(base)).toBeNull();
    expect(
      cantonPrivyCreatePartyBlocker({
        ...base,
        partyPolicy: { storedPartyId: legacy.partyId },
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
        new CantonPrivyCip103Error(
          CANTON_PRIVY_CIP103_ERROR_CODES.userRejected,
          "declined",
        ),
      ),
    ).toBe(true);
    expect(
      isCantonPrivyUserRejection(
        new CantonPrivyError("USER_REJECTED", "browser-sign", "no"),
      ),
    ).toBe(true);
    // A Privy prompt cancel (code 4001) on a plain error or object.
    expect(
      isCantonPrivyUserRejection(
        Object.assign(new Error("User rejected the request."), { code: 4001 }),
      ),
    ).toBe(true);
    expect(isCantonPrivyUserRejection({ code: 4001 })).toBe(true);
  });

  it("treats everything else as a failure", () => {
    expect(
      isCantonPrivyUserRejection(
        new CantonPrivyCip103Error(4001, "denied", {
          backendCode: "MANAGED_POLICY_DENIED",
        }),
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

describe("CantonPrivyCip103Error reason", () => {
  it("surfaces a valid data.reason as reason", () => {
    const error = new CantonPrivyCip103Error(-32000, "Party not allowed.", {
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
        new CantonPrivyCip103Error(-32000, "x", { reason }).reason,
      ).toBeUndefined();
    }
    expect(new CantonPrivyCip103Error(-32000, "x").reason).toBeUndefined();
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
  const embedded = { address: "embedded", standardWallet: { name: "Privy" } };
  const flagged = {
    address: "flagged",
    standardWallet: { isPrivyWallet: true },
  };
  const external = { address: "external", standardWallet: { name: "Phantom" } };

  it("pickPrivySolanaWallet prefers the first embedded wallet, else the first listed", () => {
    expect(pickPrivySolanaWallet([external, embedded])).toBe(embedded);
    expect(pickPrivySolanaWallet([external, flagged, embedded])).toBe(flagged);
    expect(pickPrivySolanaWallet([external])).toBe(external);
    expect(pickPrivySolanaWallet([])).toBeNull();
  });

  it("hasLinkedSolanaEmbeddedWallet matches only a Privy embedded Solana wallet", () => {
    expect(
      hasLinkedSolanaEmbeddedWallet({
        linkedAccounts: [
          { type: "wallet", walletClientType: "privy", chainType: "solana" },
        ],
      }),
    ).toBe(true);
    expect(
      hasLinkedSolanaEmbeddedWallet({
        linkedAccounts: [
          { type: "wallet", walletClientType: "privy", chainType: "ethereum" },
          { type: "wallet", walletClientType: "phantom", chainType: "solana" },
          { type: "email" },
        ],
      }),
    ).toBe(false);
    expect(hasLinkedSolanaEmbeddedWallet({ linkedAccounts: null })).toBe(false);
    expect(hasLinkedSolanaEmbeddedWallet({})).toBe(false);
    expect(hasLinkedSolanaEmbeddedWallet(null)).toBe(false);
    expect(hasLinkedSolanaEmbeddedWallet(undefined)).toBe(false);
  });

  it("cantonPrivyApprovalState applies the provider's effective rule and keeps the requested mode apart", () => {
    // Ported from apiv2's effectiveSigningMode: only Privy's embedded wallet signs in auto; no wallet means prompt.
    expect(cantonPrivyApprovalState(embedded, "auto")).toEqual({
      requested: "auto",
      effective: "auto",
      lockedReason: null,
    });
    expect(
      cantonPrivyApprovalState(
        { address: "c", standardWallet: { name: "Privy" } },
        "auto",
      ).effective,
    ).toBe("auto");
    expect(cantonPrivyApprovalState(external, "auto")).toEqual({
      requested: "auto",
      effective: "prompt",
      lockedReason: "external-wallet",
    });
    expect(cantonPrivyApprovalState(embedded, "prompt")).toEqual({
      requested: "prompt",
      effective: "prompt",
      lockedReason: null,
    });
    expect(cantonPrivyApprovalState(external, "prompt")).toEqual({
      requested: "prompt",
      effective: "prompt",
      lockedReason: "external-wallet",
    });
    // Before a wallet is selected nothing signs in auto, and nothing is locked: a switch reads `requested`.
    expect(cantonPrivyApprovalState(null, "auto")).toEqual({
      requested: "auto",
      effective: "prompt",
      lockedReason: null,
    });
    expect(cantonPrivyApprovalState(undefined, "prompt")).toEqual({
      requested: "prompt",
      effective: "prompt",
      lockedReason: null,
    });
  });

  it("cantonPrivyApprovalState agrees with the provider's getApproval()", async () => {
    const key = await createEd25519Key();
    const signMessage = vi.fn(async () => ({
      signature: new Uint8Array(64),
    }));
    for (const name of ["Privy", "Phantom"]) {
      const privyWallet = { address: key.address, standardWallet: { name } };
      for (const approval of ["auto", "prompt"] as const) {
        const provider = await createCantonPrivyCip103Provider({
          audience: "app.example",
          partyId: key.partyId,
          networkId: "canton:devnet",
          backend: { call: vi.fn() } as never,
          wallet: createCantonPrivyUserSignedWallet({
            privyWallet,
            signMessage,
            approval,
            appConfirm: async () => true,
          }),
        });
        const { lockedReason, ...state } = cantonPrivyApprovalState(
          privyWallet,
          approval,
        );
        expect(state).toEqual(provider.getApproval());
        expect(lockedReason).toBe(name === "Privy" ? null : "external-wallet");
      }
    }
  });

  it("createCantonPrivyUserSignedWallet sets the kind", () => {
    const signMessage = vi.fn(async () => new Uint8Array(64));
    const appConfirm = vi.fn(async () => true);
    const built = createCantonPrivyUserSignedWallet({
      privyWallet: embedded,
      signMessage,
      approval: "auto",
      appConfirm,
    });
    expect(built).toEqual({
      kind: "user-signed",
      privyWallet: embedded,
      signMessage,
      approval: "auto",
      appConfirm,
    });
    expect(Object.isFrozen(built)).toBe(true);
  });
});

describe("createCantonPrivyFetchClient deadline and signal", () => {
  const account: CantonPrivyCip103Account = {
    partyId: `alice::${FP}`,
    publicKeyBase64: "AAAA",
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
    const client = createCantonPrivyFetchClient({
      url: "/api/canton",
      fetch: hangingFetch as typeof fetch,
      timeoutMs: 1_000,
    });
    const call = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(1_000);
    const error = await call;
    expect(error).toBeInstanceOf(CantonPrivyCip103Error);
    expect(error).toMatchObject({
      code: CANTON_PRIVY_CIP103_ERROR_CODES.internalError,
      data: { transport: "timeout" },
    });
    expect((error as CantonPrivyCip103Error).data).not.toHaveProperty(
      "submitted",
    );
  });

  it("times out a fetch that ignores its signal and never resolves", async () => {
    vi.useFakeTimers();
    const client = createCantonPrivyFetchClient({
      url: "/api/canton",
      fetch: (() => new Promise<Response>(() => undefined)) as typeof fetch,
      timeoutMs: 1_000,
    });
    const call = client
      .call("ledgerApi", account, {} as never, {})
      .catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(1_000);
    await expect(call).resolves.toMatchObject({
      code: CANTON_PRIVY_CIP103_ERROR_CODES.internalError,
      data: { transport: "timeout" },
    });
  });

  it("times out a response body read that ignores the signal", async () => {
    vi.useFakeTimers();
    const client = createCantonPrivyFetchClient({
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
      code: CANTON_PRIVY_CIP103_ERROR_CODES.internalError,
      data: { transport: "timeout" },
    });
  });

  it("the client's signal rejects a call whose fetch ignores the signal", async () => {
    const controller = new AbortController();
    const fetchSpy = vi.fn(() => new Promise<Response>(() => undefined));
    const client = createCantonPrivyFetchClient({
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
      code: CANTON_PRIVY_CIP103_ERROR_CODES.internalError,
      data: { transport: "network" },
    });
  });

  it("the client's signal rejects a call whose body read ignores the signal", async () => {
    const controller = new AbortController();
    let bodyRead = false;
    const client = createCantonPrivyFetchClient({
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
      code: CANTON_PRIVY_CIP103_ERROR_CODES.internalError,
      data: { transport: "network" },
    });
  });

  it("answers within the deadline as usual, and clears its timer", async () => {
    vi.useFakeTimers();
    const client = createCantonPrivyFetchClient({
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
    const client = createCantonPrivyFetchClient({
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
      code: CANTON_PRIVY_CIP103_ERROR_CODES.internalError,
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
      createCantonPrivyFetchClient({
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
    const client = createCantonPrivyFetchClient({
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
        createCantonPrivyFetchClient({ url: "/api/canton", timeoutMs }),
      ).toThrow(/timeoutMs/u);
    }
  });
});
