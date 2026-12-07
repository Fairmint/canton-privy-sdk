/**
 * ENG-3268: `classifyPrivyCantonWallet` and `verifyPrivyRequest({ personalWalletsOnly })`. Privy lists an
 * organization's key-quorum wallet among a member's linked accounts like the member's own wallet; only the wallet's own
 * record (no policy, no external ID, an owner quorum of only the user) tells them apart.
 */
import type { KeyQuorum, User, Wallet } from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import { CantonPrivyError } from "../../../src/index.js";
import {
  classifyPrivyCantonWallet,
  verifyPrivyRequest,
  type PrivyNodePage,
} from "../../../src/privy-node.js";
import { createEd25519Key, type TestKey } from "../../support/index.js";

const USER = "alice";
const ACCESS = "eyJhbGciOiJFUzI1NiJ9.access.sig";
const IDENTITY = "eyJhbGciOiJFUzI1NiJ9.identity.sig";

function walletOf(key: TestKey, overrides: Partial<Wallet> = {}): Wallet {
  return {
    id: `wallet-${key.address.slice(4, 10)}`,
    address: key.address,
    chain_type: "canton",
    created_at: 1,
    exported_at: null,
    imported_at: null,
    owner_id: "quorum-own",
    policy_ids: [],
    additional_signers: [],
    ...overrides,
  };
}

function quorumOf(overrides: Partial<KeyQuorum> = {}): KeyQuorum {
  return {
    id: "quorum-own",
    authorization_keys: [],
    authorization_threshold: null,
    display_name: null,
    user_ids: [`did:privy:${USER}`],
    ...overrides,
  };
}

function apiError(status: number, retryAfter?: string): Error {
  const headers = new Headers(
    retryAfter === undefined ? {} : { "retry-after": retryAfter },
  );
  return Object.assign(new Error(`status ${String(status)}`), {
    status,
    headers,
    error: {},
  });
}

/** A structural Privy client over in-memory wallets and key quorums. */
function fakePrivy(
  wallets: readonly Wallet[],
  quorums: readonly KeyQuorum[] = [quorumOf()],
  failures: { readonly get?: unknown; readonly quorum?: unknown } = {},
) {
  const get = vi.fn(async (walletId: string): Promise<Wallet> => {
    if (failures.get !== undefined) throw failures.get;
    const found = wallets.find((wallet) => wallet.id === walletId);
    if (!found) throw apiError(404);
    return found;
  });
  const list = vi.fn(
    async (query: {
      address?: string;
      user_id?: string;
    }): Promise<PrivyNodePage<Wallet>> => ({
      data: wallets.filter(
        (wallet) =>
          query.address === undefined || wallet.address === query.address,
      ),
      next_cursor: null,
    }),
  );
  const quorumGet = vi.fn(async (id: string): Promise<KeyQuorum> => {
    if (failures.quorum !== undefined) throw failures.quorum;
    const found = quorums.find((quorum) => quorum.id === id);
    if (!found) throw apiError(404);
    return found;
  });
  return {
    client: {
      wallets: () => ({ get, list }),
      keyQuorums: () => ({ get: quorumGet }),
    },
    get,
    list,
    quorumGet,
  };
}

describe("classifyPrivyCantonWallet", () => {
  it("takes a wallet with no policy, no external ID and an owner quorum of only the user as the user's own", async () => {
    const key = await createEd25519Key("own");
    const wallet = walletOf(key);
    const privy = fakePrivy([wallet]);
    await expect(
      classifyPrivyCantonWallet({
        client: privy.client,
        userId: USER,
        wallet: { address: key.address, walletId: wallet.id },
      }),
    ).resolves.toEqual({ personal: true, walletId: wallet.id });
    expect(privy.quorumGet).toHaveBeenCalledWith("quorum-own", {});
  });

  it("compares the quorum's member canonically, with or without did:privy:", async () => {
    const key = await createEd25519Key("own");
    const wallet = walletOf(key);
    const privy = fakePrivy([wallet], [quorumOf({ user_ids: [USER] })]);
    await expect(
      classifyPrivyCantonWallet({
        client: privy.client,
        userId: `did:privy:${USER}`,
        wallet: { address: key.address, walletId: wallet.id },
      }),
    ).resolves.toMatchObject({ personal: true });
  });

  const refusals: readonly (readonly [
    string,
    Partial<Wallet>,
    Partial<KeyQuorum> | null,
    string,
  ])[] = [
    ["a policy", { policy_ids: ["policy-org"] }, null, "privy-policy"],
    [
      "an external ID",
      { external_id: "canton_privy_org" },
      null,
      "privy-external-id",
    ],
    ["no owner", { owner_id: null }, null, "privy-owner"],
    ["archived", { archived_at: 5 }, null, "privy-archived"],
    ["another chain", { chain_type: "solana" }, null, "privy-not-found"],
    [
      "an owner quorum with another member",
      {},
      { user_ids: [USER, "bob"] },
      "privy-owner",
    ],
    [
      "an owner quorum of someone else",
      {},
      { user_ids: ["bob"] },
      "privy-owner",
    ],
    [
      "an owner quorum with an authorization key (the key-format live check's shape)",
      {},
      {
        authorization_keys: [{ public_key: "MFkw-key", display_name: null }],
      },
      "privy-owner",
    ],
    [
      "an owner quorum with a nested quorum",
      {},
      { key_quorum_ids: ["quorum-other"] },
      "privy-owner",
    ],
    [
      "an owner quorum of threshold 2",
      {},
      { authorization_threshold: 2 },
      "privy-owner",
    ],
    ["an owner quorum with no members", {}, { user_ids: null }, "privy-owner"],
  ];
  it.each(refusals)(
    "refuses a wallet with %s",
    async (_name, walletOverrides, quorumOverrides, reason) => {
      const key = await createEd25519Key("org");
      const wallet = walletOf(key, walletOverrides);
      const privy = fakePrivy([wallet], [quorumOf(quorumOverrides ?? {})]);
      await expect(
        classifyPrivyCantonWallet({
          client: privy.client,
          userId: USER,
          wallet: { address: key.address, walletId: wallet.id },
        }),
      ).resolves.toEqual({ personal: false, reason });
    },
  );

  it("refuses an address that is not the wallet's, a 404 and a missing owner quorum", async () => {
    const [key, other] = [
      await createEd25519Key("a"),
      await createEd25519Key("b"),
    ];
    const wallet = walletOf(key);
    const privy = fakePrivy([wallet], []);
    await expect(
      classifyPrivyCantonWallet({
        client: privy.client,
        userId: USER,
        wallet: { address: other.address, walletId: wallet.id },
      }),
    ).resolves.toEqual({ personal: false, reason: "privy-not-found" });
    await expect(
      classifyPrivyCantonWallet({
        client: privy.client,
        userId: USER,
        wallet: { address: key.address, walletId: "wallet-gone" },
      }),
    ).resolves.toEqual({ personal: false, reason: "privy-not-found" });
    await expect(
      classifyPrivyCantonWallet({
        client: privy.client,
        userId: USER,
        wallet: { address: key.address, walletId: wallet.id },
      }),
    ).resolves.toEqual({ personal: false, reason: "privy-owner" });
  });

  it("looks the wallet up by address without an ID, and needs exactly one match", async () => {
    const key = await createEd25519Key("own");
    const wallet = walletOf(key);
    const one = fakePrivy([wallet]);
    await expect(
      classifyPrivyCantonWallet({
        client: one.client,
        userId: USER,
        wallet: { address: key.address },
      }),
    ).resolves.toEqual({ personal: true, walletId: wallet.id });
    expect(one.list).toHaveBeenCalledWith(
      { address: key.address, chain_type: "canton", include_archived: true },
      {},
    );
    expect(one.get).not.toHaveBeenCalled();
    for (const wallets of [[], [wallet, { ...wallet, id: "wallet-twin" }]]) {
      await expect(
        classifyPrivyCantonWallet({
          client: fakePrivy(wallets).client,
          userId: USER,
          wallet: { address: key.address },
        }),
      ).resolves.toEqual({ personal: false, reason: "privy-not-found" });
    }
  });

  it("throws Privy's failures, never answering them as not the user's own", async () => {
    const key = await createEd25519Key("own");
    const wallet = walletOf(key);
    const input = {
      userId: USER,
      wallet: { address: key.address, walletId: wallet.id },
    };
    await expect(
      classifyPrivyCantonWallet({
        ...input,
        client: fakePrivy([wallet], [quorumOf()], { get: apiError(500) })
          .client,
      }),
    ).rejects.toMatchObject({ code: "PRIVY_UNAVAILABLE", retryable: true });
    const limited = await classifyPrivyCantonWallet({
      ...input,
      client: fakePrivy([wallet], [quorumOf()], { get: apiError(429, "7") })
        .client,
    }).catch((caught: unknown) => caught);
    expect(limited).toBeInstanceOf(CantonPrivyError);
    expect(limited).toMatchObject({
      code: "PRIVY_RATE_LIMITED",
      retryAfterMs: 7000,
    });
    await expect(
      classifyPrivyCantonWallet({
        ...input,
        client: fakePrivy([wallet], [quorumOf()], { quorum: apiError(502) })
          .client,
      }),
    ).rejects.toMatchObject({ code: "PRIVY_UNAVAILABLE" });
  });

  it("refuses bad input", async () => {
    const key = await createEd25519Key("own");
    const privy = fakePrivy([]);
    await expect(
      classifyPrivyCantonWallet({
        client: {} as never,
        userId: USER,
        wallet: { address: key.address },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      classifyPrivyCantonWallet({
        client: privy.client,
        userId: "",
        wallet: { address: key.address },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });
});

describe("verifyPrivyRequest personalWalletsOnly", () => {
  async function setup(options: {
    readonly linked: readonly Wallet[];
    readonly listed?: readonly Wallet[];
    readonly all: readonly Wallet[];
    readonly quorums?: readonly KeyQuorum[];
  }) {
    const privy = fakePrivy(options.all, options.quorums ?? [quorumOf()]);
    privy.list.mockImplementation(async () => ({
      data: options.listed ?? [],
      next_cursor: null,
    }));
    const identity = {
      id: `did:privy:${USER}`,
      created_at: 1,
      has_accepted_terms: false,
      is_guest: false,
      mfa_methods: [],
      linked_accounts: options.linked.map((wallet) => ({
        type: "wallet",
        chain_type: "canton",
        wallet_client_type: "privy",
        address: wallet.address,
        id: wallet.id,
      })),
    } as unknown as User;
    const client = {
      utils: () => ({
        auth: () => ({
          verifyAccessToken: async () => ({
            app_id: "app",
            issuer: "privy.io",
            issued_at: 1,
            expiration: 2,
            session_id: "s",
            user_id: `did:privy:${USER}`,
          }),
          verifyIdentityToken: async () => identity,
        }),
      }),
      wallets: privy.client.wallets,
      keyQuorums: privy.client.keyQuorums,
    };
    const request = new Request("https://app.test/canton", {
      method: "POST",
      headers: {
        authorization: `Bearer ${ACCESS}`,
        "privy-id-token": IDENTITY,
      },
    });
    return { privy, client, request };
  }

  it("drops an organization's wallet from the identity token's wallets", async () => {
    const [own, org] = [
      await createEd25519Key("own"),
      await createEd25519Key("org"),
    ];
    const ownWallet = walletOf(own);
    const orgWallet = walletOf(org, {
      owner_id: "quorum-org",
      policy_ids: ["policy-org"],
    });
    const t = await setup({
      linked: [orgWallet, ownWallet],
      all: [orgWallet, ownWallet],
    });
    const caller = await verifyPrivyRequest({
      client: t.client,
      personalWalletsOnly: true,
    })(t.request);
    expect(caller?.identity.cantonWallets).toEqual([
      { address: own.address, walletId: ownWallet.id },
    ]);
    // Without the option, both are kept (unchanged default).
    const all = await verifyPrivyRequest({ client: t.client })(t.request);
    expect(all?.identity.cantonWallets.map((w) => w.address)).toEqual([
      org.address,
      own.address,
    ]);
  });

  it("drops an organization's wallet from the listing fallback, fetching only owners", async () => {
    const [own, org] = [
      await createEd25519Key("own"),
      await createEd25519Key("org"),
    ];
    const ownWallet = walletOf(own);
    const orgWallet = walletOf(org, { owner_id: "quorum-org" });
    const t = await setup({
      linked: [],
      listed: [orgWallet, ownWallet],
      all: [],
      quorums: [
        quorumOf(),
        quorumOf({ id: "quorum-org", user_ids: [USER, "bob"] }),
      ],
    });
    const caller = await verifyPrivyRequest({
      client: t.client,
      personalWalletsOnly: true,
    })(t.request);
    expect(caller?.identity.cantonWallets).toEqual([
      { address: own.address, walletId: ownWallet.id },
    ]);
    expect(t.privy.get).not.toHaveBeenCalled();
    expect(t.privy.quorumGet).toHaveBeenCalledTimes(2);
  });

  it("throws a Privy failure while classifying", async () => {
    const own = await createEd25519Key("own");
    const ownWallet = walletOf(own);
    const t = await setup({ linked: [ownWallet], all: [ownWallet] });
    t.privy.quorumGet.mockRejectedValue(apiError(503));
    await expect(
      verifyPrivyRequest({ client: t.client, personalWalletsOnly: true })(
        t.request,
      ),
    ).rejects.toMatchObject({ code: "PRIVY_UNAVAILABLE" });
  });

  it("refuses at construction a client without keyQuorums", async () => {
    const t = await setup({ linked: [], all: [] });
    expect(() =>
      verifyPrivyRequest({
        client: { utils: t.client.utils, wallets: t.client.wallets },
        personalWalletsOnly: true,
      }),
    ).toThrow(CantonPrivyError);
    expect(() =>
      verifyPrivyRequest({
        client: t.client,
        personalWalletsOnly: "yes" as never,
      }),
    ).toThrow(CantonPrivyError);
  });
});
