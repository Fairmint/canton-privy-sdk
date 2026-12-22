/**
 * `verifyPrivyRequest`: with a fake client for every branch, and with a real `PrivyClient` (its own ES256 verification
 * and its HTTP listing against the fake Privy API) for the whole path.
 */
import { PrivyClient, type User, type Wallet } from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import { CantonPrivyError } from "../../../src/index.js";
import { authRefusalOf } from "../../../src/internal/auth-refusal.js";
import {
  verifyPrivyRequest,
  type PrivyNodeAuth,
  type PrivyNodePage,
  type PrivyVerifiedCaller,
} from "../../../src/privy-node.js";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  type CantonPrivyServerErrorEvent,
  type CantonPrivyServerOptions,
} from "../../../src/server.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  createEd25519Key,
  createTestLedger,
  type TestKey,
} from "../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
} from "../../support/privy-api.js";
import { createPrivyTokens } from "../../support/privy-tokens.js";

const ACCESS =
  "eyJhbGciOiJFUzI1NiJ9.access-token-payload.signature-never-logged";
const IDENTITY =
  "eyJhbGciOiJFUzI1NiJ9.identity-token-payload.signature-never-logged";

function cantonAccount(key: TestKey, id = "wallet-linked") {
  return {
    type: "wallet",
    chain_type: "canton",
    wallet_client_type: "privy",
    address: key.address,
    id,
  };
}

function walletOf(key: TestKey, overrides: Partial<Wallet> = {}): Wallet {
  return {
    id: "wallet-listed",
    address: key.address,
    chain_type: "canton",
    created_at: 1,
    exported_at: null,
    imported_at: null,
    owner_id: "user-quorum",
    policy_ids: [],
    additional_signers: [],
    ...overrides,
  };
}

/** A structural client: token verification and one wallet listing, each replaceable. */
function fakeClient(
  options: {
    readonly accessUserId?: string;
    readonly identity?: Partial<User> & { readonly id: string };
    readonly pages?: readonly PrivyNodePage<Wallet>[];
    readonly verifyAccess?: PrivyNodeAuth["verifyAccessToken"];
    readonly listError?: unknown;
  } = {},
) {
  const verifyAccessToken = vi.fn(
    options.verifyAccess ??
      (async (token: string) => {
        if (token !== ACCESS) throw new Error(`bad token ${token}`);
        return {
          app_id: APP_ID,
          issuer: "privy.io",
          issued_at: 1,
          expiration: 2,
          session_id: "s",
          user_id: options.accessUserId ?? "did:privy:alice",
        };
      }),
  );
  const verifyIdentityToken = vi.fn(async (token: string) => {
    if (token !== IDENTITY) throw new Error(`bad token ${token}`);
    return {
      created_at: 1,
      has_accepted_terms: false,
      is_guest: false,
      linked_accounts: [],
      mfa_methods: [],
      ...(options.identity ?? { id: "did:privy:alice" }),
    } as User;
  });
  const pages = options.pages ?? [{ data: [], next_cursor: null }];
  const list = vi.fn(
    async (query: { cursor?: string }): Promise<PrivyNodePage<Wallet>> => {
      if (options.listError !== undefined) throw options.listError;
      return pages[Number(query.cursor ?? "0")] ?? { data: [] };
    },
  );
  return {
    client: {
      utils: () => ({
        auth: () => ({ verifyAccessToken, verifyIdentityToken }),
      }),
      wallets: () => ({ list }),
    },
    verifyAccessToken,
    verifyIdentityToken,
    list,
  };
}

function request(
  headers: Record<string, string> = {
    authorization: `Bearer ${ACCESS}`,
    "privy-id-token": IDENTITY,
  },
) {
  return new Request("https://app.test/canton", { method: "POST", headers });
}

describe("verifyPrivyRequest with a fake client", () => {
  it("returns the canonical subject and the identity token's Canton wallets", async () => {
    const key = await createEd25519Key();
    const fake = fakeClient({
      identity: {
        id: "did:privy:alice",
        linked_accounts: [
          { type: "email", address: "a@example.test" },
          cantonAccount(key),
        ] as User["linked_accounts"],
      },
    });
    const caller = await verifyPrivyRequest({ client: fake.client })(request());
    expect(caller).toEqual({
      subject: "alice",
      identity: {
        userId: "alice",
        cantonWallets: [{ address: key.address, walletId: "wallet-linked" }],
      },
    });
    expect(fake.list).not.toHaveBeenCalled();
    // The identity plugs into the server's identity check.
    expect(
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller?.identity,
        publicKeyDer: key.publicKeyDer,
      }).address,
    ).toBe(key.address);
    const other = await createEd25519Key("mallory");
    expect(() =>
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller?.identity,
        publicKeyDer: other.publicKeyDer,
      }),
    ).toThrow(
      expect.objectContaining({ code: "PRIVY_LINKED_WALLET_REQUIRED" }),
    );
  });

  it("falls back to wallets().list when the identity token shows no Canton wallet", async () => {
    const key = await createEd25519Key();
    const archived = await createEd25519Key("old");
    const fake = fakeClient({
      pages: [
        {
          data: [
            walletOf(archived, { id: "w-archived", archived_at: 5 }),
            walletOf(key, { id: "w-eth", chain_type: "ethereum" }),
          ],
          next_cursor: "1",
        },
        { data: [walletOf(key)], next_cursor: "" },
      ],
    });
    const caller = await verifyPrivyRequest({ client: fake.client })(request());
    expect(caller?.identity.cantonWallets).toEqual([
      { address: key.address, walletId: "wallet-listed" },
    ]);
    expect(fake.list).toHaveBeenCalledTimes(2);
    expect(fake.list.mock.calls[0]?.[0]).toEqual({
      user_id: "did:privy:alice",
      chain_type: "canton",
    });
    expect(fake.list.mock.calls[1]?.[0]).toEqual({
      user_id: "did:privy:alice",
      chain_type: "canton",
      cursor: "1",
    });
    expect(
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller?.identity,
        publicKeyDer: key.publicKeyDer,
      }).address,
    ).toBe(key.address);
  });

  it("returns an empty wallet list when Privy lists none", async () => {
    const fake = fakeClient();
    const caller = await verifyPrivyRequest({ client: fake.client })(request());
    expect(caller?.identity.cantonWallets).toEqual([]);
  });

  it("refuses tokens naming different users, compared canonically", async () => {
    const mismatched = fakeClient({ identity: { id: "did:privy:mallory" } });
    await expect(
      verifyPrivyRequest({ client: mismatched.client })(request()),
    ).resolves.toBeNull();
    // The same user in its two forms is one user.
    const sameUser = fakeClient({
      accessUserId: "did:privy:alice",
      identity: { id: "alice" },
    });
    await expect(
      verifyPrivyRequest({ client: sameUser.client })(request()),
    ).resolves.toMatchObject({ subject: "alice" });
  });

  it("refuses an expired or invalid token without echoing it", async () => {
    const fake = fakeClient({
      verifyAccess: async () => {
        throw new Error(`Authentication token expired: ${ACCESS}`);
      },
    });
    await expect(
      verifyPrivyRequest({ client: fake.client })(request()),
    ).resolves.toBeNull();
  });

  it("refuses missing or malformed headers before verifying anything", async () => {
    for (const headers of [
      {},
      { authorization: `Bearer ${ACCESS}` },
      { "privy-id-token": IDENTITY },
      { authorization: ACCESS, "privy-id-token": IDENTITY },
      { authorization: "Bearer ", "privy-id-token": IDENTITY },
      { authorization: `Basic ${ACCESS}`, "privy-id-token": IDENTITY },
    ]) {
      const fake = fakeClient();
      await expect(
        verifyPrivyRequest({ client: fake.client })(request(headers)),
      ).resolves.toBeNull();
      expect(fake.verifyAccessToken).not.toHaveBeenCalled();
      expect(fake.verifyIdentityToken).not.toHaveBeenCalled();
    }
  });

  it("reads the tokens with the app's own readers", async () => {
    const fake = fakeClient();
    const verify = verifyPrivyRequest({
      client: fake.client,
      accessToken: (r) => r.headers.get("x-access"),
      identityToken: () => IDENTITY,
    });
    await expect(
      verify(request({ "x-access": ACCESS })),
    ).resolves.toMatchObject({ subject: "alice" });
    const throwing = verifyPrivyRequest({
      client: fake.client,
      accessToken: () => {
        throw new Error("reader failed");
      },
    });
    await expect(throwing(request())).resolves.toBeNull();
  });

  it("verifies the access token alone with identityToken: false, and always lists the wallets", async () => {
    const key = await createEd25519Key();
    const fake = fakeClient({ pages: [{ data: [walletOf(key)] }] });
    const verify = verifyPrivyRequest({
      client: fake.client,
      identityToken: false,
    });
    await expect(
      verify(request({ authorization: `Bearer ${ACCESS}` })),
    ).resolves.toEqual({
      subject: "alice",
      identity: {
        userId: "alice",
        cantonWallets: [{ address: key.address, walletId: "wallet-listed" }],
      },
    });
    // An identity token sent anyway is not read.
    await expect(verify(request())).resolves.toMatchObject({
      subject: "alice",
    });
    expect(fake.verifyIdentityToken).not.toHaveBeenCalled();
    expect(fake.list).toHaveBeenCalledTimes(2);
    // The access token is still required.
    await expect(
      verify(request({ "privy-id-token": IDENTITY })),
    ).resolves.toBeNull();
    expect(() =>
      verifyPrivyRequest({ client: fake.client, identityToken: true as never }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
  });

  it("tells the server's onError which check refused a request, never the caller", async () => {
    const access = { authorization: `Bearer ${ACCESS}` };
    const both = { ...access, "privy-id-token": IDENTITY };
    const badAccess = async () => {
      throw new Error(`expired: ${ACCESS}`);
    };
    const rows: readonly [
      Record<string, string>,
      Parameters<typeof fakeClient>[0],
      RegExp,
    ][] = [
      [{ "privy-id-token": IDENTITY }, {}, /no access token/u],
      [{ ...both, authorization: `Basic ${ACCESS}` }, {}, /no access token/u],
      [
        access,
        {},
        /no identity token.*"Return user data in an identity token"/u,
      ],
      [
        both,
        { verifyAccess: badAccess },
        /access token could not be verified.*jwtVerificationKey/u,
      ],
      [
        { ...access, "privy-id-token": "another-token" },
        {},
        /identity token could not be verified.*jwtVerificationKey/u,
      ],
      [both, { accessUserId: "did:privy:mallory" }, /different users/u],
      [both, { identity: { id: 7 as never } }, /names no user/u],
      [
        both,
        { verifyAccess: async () => ({ user_id: 7 }) as never },
        /names no user/u,
      ],
    ];
    for (const [headers, options, reason] of rows) {
      const events: CantonPrivyServerErrorEvent[] = [];
      const server = await createCantonPrivyServer<PrivyVerifiedCaller>({
        audience: AUDIENCE,
        networkId: "canton:devnet",
        secret: SECRET,
        synchronizerId: SYNCHRONIZER,
        ledger: createTestLedger(),
        authenticate: verifyPrivyRequest({
          client: fakeClient(options).client,
        }),
        policy: { writes: () => true, account: async (_c, claimed) => claimed },
        onError: (event) => events.push(event),
      });
      const response = await server.handle(
        new Request("https://app.test/canton", { headers }),
      );
      expect(response.status).toBe(401);
      await expect(response.json()).resolves.toEqual({
        error: {
          code: 4100,
          message: "Unauthorized.",
          data: { submitted: false },
        },
      });
      const cause = events[0]?.cause as Error;
      expect(events).toHaveLength(1);
      expect(cause.message).toMatch(reason);
      expect(cause.cause).toBeUndefined();
      for (const secret of [ACCESS, IDENTITY, "another-token", "mallory"]) {
        expect(`${cause.message} ${cause.stack ?? ""}`).not.toContain(secret);
      }
    }
  });

  it("forgets an earlier refusal once the same request verifies", async () => {
    let expired = true;
    const fake = fakeClient();
    const verifyAccess = fake.verifyAccessToken.getMockImplementation()!;
    fake.verifyAccessToken.mockImplementation(async (token) => {
      if (expired) throw new Error("expired");
      return verifyAccess(token);
    });
    const verify = verifyPrivyRequest({ client: fake.client });
    const once = request();
    await expect(verify(once)).resolves.toBeNull();
    expect(authRefusalOf(once)).toMatch(/access token could not be verified/u);
    expired = false;
    await expect(verify(once)).resolves.toMatchObject({ subject: "alice" });
    expect(authRefusalOf(once)).toBeUndefined();
    // Not a Request: refused, as before.
    await expect(verify(undefined as never)).resolves.toBeNull();
  });

  it("throws PRIVY_UNAVAILABLE without the tokens when the listing fails", async () => {
    const fake = fakeClient({
      listError: Object.assign(new Error(`echo ${ACCESS} ${IDENTITY}`), {
        status: 503,
        headers: new Headers(),
        error: { error: `echo ${ACCESS}` },
      }),
    });
    const error = await verifyPrivyRequest({ client: fake.client })(
      request(),
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      phase: "identity",
      retryable: true,
      safeContext: { privyStatus: 503 },
    });
    const text = `${String(error)} ${JSON.stringify(error)} ${(error as Error).stack ?? ""}`;
    expect(text).not.toContain(ACCESS);
    expect(text).not.toContain(IDENTITY);
    expect((error as CantonPrivyError).cause).toBeUndefined();
  });

  it("refuses a listing that never ends", async () => {
    const fake = fakeClient();
    fake.list.mockImplementation(async () => ({ data: [], next_cursor: "0" }));
    await expect(
      verifyPrivyRequest({ client: fake.client })(request()),
    ).rejects.toMatchObject({ code: "PRIVY_INVALID_RESPONSE" });
  });

  it("refuses a client that is not a PrivyClient", () => {
    expect(() => verifyPrivyRequest({ client: {} as never })).toThrow(
      expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }),
    );
    expect(() =>
      verifyPrivyRequest({
        client: fakeClient().client,
        accessToken: "Bearer x" as never,
      }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
  });

  it("is a server's authenticate as it is", () => {
    const authenticate: CantonPrivyServerOptions<PrivyVerifiedCaller>["authenticate"] =
      verifyPrivyRequest({ client: fakeClient().client });
    expect(typeof authenticate).toBe("function");
  });
});

describe("verifyPrivyRequest with a real PrivyClient", () => {
  async function setup() {
    const key = await createEd25519Key();
    const api = createFakePrivyApi(key);
    const tokens = createPrivyTokens();
    const client = new PrivyClient({
      appId: APP_ID,
      appSecret: APP_SECRET,
      apiUrl: API_URL,
      fetch: api.fetch,
      maxRetries: 0,
      logLevel: "off",
      jwtVerificationKey: tokens.verificationKey,
    });
    return { key, api, tokens, verify: verifyPrivyRequest({ client }) };
  }

  it("verifies both tokens and reads the linked wallet from the identity token", async () => {
    const s = await setup();
    const caller = await s.verify(
      request({
        authorization: `Bearer ${s.tokens.accessToken("did:privy:alice")}`,
        "privy-id-token": s.tokens.identityToken("did:privy:alice", [
          cantonAccount(s.key),
        ]),
      }),
    );
    expect(caller).toEqual({
      subject: "alice",
      identity: {
        userId: "alice",
        cantonWallets: [{ address: s.key.address, walletId: "wallet-linked" }],
      },
    });
    expect(s.api.calls("GET", /^\/v1\/wallets$/u)).toHaveLength(0);
  });

  it("lists the user's canton wallets over HTTP when the token shows none", async () => {
    const s = await setup();
    s.api.wallets.push(walletOf(s.key, { id: "wallet-9" }));
    s.api.walletUsers.set("wallet-9", "did:privy:alice");
    const caller = await s.verify(
      request({
        authorization: `Bearer ${s.tokens.accessToken("did:privy:alice")}`,
        "privy-id-token": s.tokens.identityToken("did:privy:alice", []),
      }),
    );
    expect(caller?.identity.cantonWallets).toEqual([
      { address: s.key.address, walletId: "wallet-9" },
    ]);
    const [listing] = s.api.calls("GET", /^\/v1\/wallets$/u);
    expect(listing?.search.get("user_id")).toBe("did:privy:alice");
    expect(listing?.search.get("chain_type")).toBe("canton");
  });

  it("refuses an expired access token, a foreign identity token and a token of another key", async () => {
    const s = await setup();
    const identity = s.tokens.identityToken("did:privy:alice", []);
    const stranger = createPrivyTokens();
    for (const headers of [
      {
        authorization: `Bearer ${s.tokens.accessToken("did:privy:alice", { expiresIn: -60 })}`,
        "privy-id-token": identity,
      },
      {
        authorization: `Bearer ${s.tokens.accessToken("did:privy:alice")}`,
        "privy-id-token": s.tokens.identityToken("did:privy:bob", []),
      },
      {
        authorization: `Bearer ${stranger.accessToken("did:privy:alice")}`,
        "privy-id-token": identity,
      },
    ]) {
      await expect(s.verify(request(headers))).resolves.toBeNull();
    }
    expect(s.api.requests).toHaveLength(0);
  });

  it("answers a Privy failure of the listing as PRIVY_RATE_LIMITED with Retry-After", async () => {
    const s = await setup();
    s.api.state.override = (r) =>
      r.path === "/v1/wallets"
        ? new Response(JSON.stringify({ error: "slow down" }), {
            status: 429,
            headers: { "content-type": "application/json", "retry-after": "7" },
          })
        : undefined;
    await expect(
      s.verify(
        request({
          authorization: `Bearer ${s.tokens.accessToken("did:privy:alice")}`,
          "privy-id-token": s.tokens.identityToken("did:privy:alice", []),
        }),
      ),
    ).rejects.toMatchObject({
      code: "PRIVY_RATE_LIMITED",
      retryable: true,
      retryAfterMs: 7000,
      outcome: "not-submitted",
    });
  });
});
