/**
 * `createPrivyKeyQuorum`, `createPrivyCantonPolicy`, `pregenerateCantonPrivyUserWallet`, `resolvePrivyUserIds` and
 * `listPrivyCantonWallets` against a real `PrivyClient` over the fake Privy API (live shapes: quorum user IDs carry
 * `did:privy:`, keys come back as sent, rule names at most 50 characters, policy names at most 100).
 */
import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { describe, expect, it } from "vitest";

import {
  CantonPrivyError,
  deriveCantonPrivyStableId,
} from "../../../src/index.js";
import {
  createPrivyCantonPolicy,
  createPrivyKeyQuorum,
  createPrivyNodeOrganizationQuorum,
  listPrivyCantonWallets,
  pregenerateCantonPrivyUserWallet,
  resolvePrivyUserIds,
} from "../../../src/privy-node.js";
import { createEd25519Key } from "../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  BASIC,
  createFakePrivyApi,
  json,
} from "../../support/privy-api.js";

async function setup() {
  const key = await createEd25519Key("acme");
  const api = createFakePrivyApi(key);
  const client = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  });
  return { key, api, client };
}

/** The same DER bytes, base64 with its padding stripped: one key in another encoding. */
const unpadded = (der: string) => der.replace(/=+$/u, "");

function expectNoSecret(error: unknown, secrets: readonly string[]) {
  const text = [
    String(error),
    JSON.stringify(error, Object.getOwnPropertyNames(error)),
  ].join("\n");
  for (const secret of secrets) expect(text).not.toContain(secret);
}

describe("createPrivyKeyQuorum", () => {
  it("sends users as did:privy:, keys as base64 DER and the app's key last, and answers the quorum", async () => {
    const s = await setup();
    const [member, app] = [
      await generateP256KeyPair(),
      await generateP256KeyPair(),
    ];
    const quorum = await createPrivyKeyQuorum({
      client: s.client,
      userIds: ["alice", "did:privy:bob"],
      publicKeysDer: [member.publicKey],
      includeAppKey: { publicKeyDer: app.publicKey },
      threshold: 3,
      displayName: "Treasury",
    });
    expect(s.api.calls("POST", /^\/v1\/key_quorums$/u)[0]?.body).toEqual({
      user_ids: ["did:privy:alice", "did:privy:bob"],
      public_keys: [member.publicKey, app.publicKey],
      authorization_threshold: 3,
      display_name: "Treasury",
    });
    expect(quorum).toEqual({
      keyQuorumId: "kq-1",
      threshold: 3,
      userIds: ["did:privy:alice", "did:privy:bob"],
      authorizationPublicKeysDer: [member.publicKey, app.publicKey],
    });
    // Idempotent: Privy answers an identical create with the earlier quorum.
    await expect(
      createPrivyKeyQuorum({
        client: s.client,
        userIds: ["did:privy:alice", "bob"],
        publicKeysDer: [member.publicKey],
        includeAppKey: { publicKeyDer: app.publicKey },
        threshold: 3,
        displayName: "Treasury",
      }),
    ).resolves.toEqual(quorum);
    expect(s.api.quorums.size).toBe(1);
  });

  it("bounds the threshold by users plus keys, and refuses bad members before any request", async () => {
    const s = await setup();
    const key = await generateP256KeyPair();
    const other = await generateP256KeyPair();
    const base = {
      client: s.client,
      userIds: ["alice"],
      publicKeysDer: [key.publicKey],
      threshold: 2,
      displayName: "Q",
    };
    for (const overrides of [
      { threshold: 3 },
      { threshold: 0 },
      { threshold: 1.5 },
      { userIds: [], publicKeysDer: [] },
      { userIds: ["alice", "did:privy:alice"] },
      { userIds: [""] },
      { userIds: ["did:privy:"] },
      { userIds: [" alice"] },
      { publicKeysDer: [key.publicKey, unpadded(key.publicKey)] },
      { includeAppKey: { publicKeyDer: key.publicKey } },
      { includeAppKey: other.publicKey },
      { publicKeysDer: ["AAAA"] },
      { publicKeysDer: [key.privateKey] },
      { displayName: "x".repeat(51) },
      { displayName: "" },
      { keyQuorumId: " " },
      { client: {} },
    ]) {
      await expect(
        createPrivyKeyQuorum({ ...base, ...overrides } as never),
        JSON.stringify(Object.keys(overrides)),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(s.api.requests).toHaveLength(0);
    // Users plus keys is the highest threshold; a quorum of keys alone is accepted (the docs warn).
    await expect(
      createPrivyKeyQuorum({
        ...base,
        includeAppKey: { publicKeyDer: other.publicKey },
        threshold: 3,
      }),
    ).resolves.toMatchObject({ threshold: 3 });
    await expect(
      createPrivyKeyQuorum({ ...base, userIds: [], threshold: 1 }),
    ).resolves.toMatchObject({ userIds: [], threshold: 1 });
  });

  it("resumes with a quorum by ID only when its keys match byte for byte", async () => {
    const s = await setup();
    const key = await generateP256KeyPair();
    const other = await generateP256KeyPair();
    const options = {
      client: s.client,
      userIds: ["alice"],
      publicKeysDer: [key.publicKey],
      threshold: 2,
      displayName: "Q",
    };
    const created = await createPrivyKeyQuorum(options);
    const quorum = s.api.quorums.get(created.keyQuorumId)!;
    const resume = () =>
      createPrivyKeyQuorum({ ...options, keyQuorumId: created.keyQuorumId });
    await expect(resume()).resolves.toEqual(created);
    // The same bytes in another base64 form are the same key.
    quorum.authorization_keys = [
      { public_key: unpadded(key.publicKey), display_name: null },
    ];
    await expect(resume()).resolves.toMatchObject({
      keyQuorumId: created.keyQuorumId,
    });
    // One byte different, another key, an extra key or none: refused.
    const bytes = Buffer.from(key.publicKey, "base64");
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 1;
    for (const keys of [
      [bytes.toString("base64")],
      [other.publicKey],
      [key.publicKey, other.publicKey],
      [],
    ]) {
      quorum.authorization_keys = keys.map((public_key) => ({
        public_key,
        display_name: null,
      }));
      await expect(resume(), String(keys.length)).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        safeContext: { keyQuorumId: created.keyQuorumId },
      });
    }
    expect(s.api.calls("POST", /^\/v1\/key_quorums$/u)).toHaveLength(1);
  });

  it("checks Privy's answer to a create exactly", async () => {
    const s = await setup();
    const key = await generateP256KeyPair();
    const other = await generateP256KeyPair();
    s.api.state.replaceResponse = (request) =>
      request.method === "POST" && request.path === "/v1/key_quorums"
        ? json(200, {
            id: "kq-9",
            authorization_keys: [
              { public_key: other.publicKey, display_name: null },
            ],
            authorization_threshold: 1,
            display_name: "Q",
            user_ids: [],
          })
        : undefined;
    await expect(
      createPrivyKeyQuorum({
        client: s.client,
        userIds: [],
        publicKeysDer: [key.publicKey],
        threshold: 1,
        displayName: "Q",
      }),
    ).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      safeContext: { keyQuorumId: "kq-9" },
    });
  });
});

describe("createPrivyCantonPolicy", () => {
  async function withQuorum() {
    const s = await setup();
    const quorum = await createPrivyKeyQuorum({
      client: s.client,
      userIds: ["alice", "bob"],
      threshold: 2,
      displayName: "Acme",
    });
    return { ...s, keyQuorumId: quorum.keyQuorumId };
  }

  const always = {
    field_source: "system",
    field: "current_unix_timestamp",
    operator: "gt",
    value: "0",
  };

  it("allows every method and denies private key export by default, owned by the quorum", async () => {
    const s = await withQuorum();
    const { policyId } = await createPrivyCantonPolicy({
      client: s.client,
      name: "Acme canton signatures",
      owner: { keyQuorumId: s.keyQuorumId },
    });
    const [request] = s.api.calls("POST", /^\/v1\/policies$/u);
    expect(request?.body).toEqual({
      version: "1.0",
      name: "Acme canton signatures",
      chain_type: "canton",
      owner_id: s.keyQuorumId,
      rules: [
        {
          name: "Acme canton signatures",
          method: "*",
          action: "ALLOW",
          conditions: [always],
        },
        {
          name: "Deny private key export",
          method: "exportPrivateKey",
          action: "DENY",
          conditions: [always],
        },
      ],
    });
    expect(request?.headers.get("privy-idempotency-key")).toMatch(
      /^privy_policy_/u,
    );
    expect(s.api.policies.get(policyId)).toMatchObject({
      owner_id: s.keyQuorumId,
    });
  });

  it("is idempotent by name and owner: the earlier policy is found, never created twice", async () => {
    const s = await withQuorum();
    const options = {
      client: s.client,
      name: "Acme canton signatures",
      owner: { keyQuorumId: s.keyQuorumId },
    };
    const first = await createPrivyCantonPolicy(options);
    // Over several listing pages.
    s.api.state.pageSize = 1;
    await createPrivyCantonPolicy({
      ...options,
      name: "Another policy",
    });
    await expect(createPrivyCantonPolicy(options)).resolves.toEqual(first);
    expect(s.api.policies.size).toBe(2);
    // The same name for another owner is another policy.
    const other = await createPrivyKeyQuorum({
      client: s.client,
      userIds: ["carol"],
      threshold: 1,
      displayName: "Other",
    });
    const second = await createPrivyCantonPolicy({
      ...options,
      owner: { keyQuorumId: other.keyQuorumId },
    });
    expect(second.policyId).not.toBe(first.policyId);
    expect(s.api.policies.size).toBe(3);
  });

  it("is idempotent for an authorization key owner, through the key quorum Privy makes of it", async () => {
    const s = await setup();
    const owner = await generateP256KeyPair();
    const other = await generateP256KeyPair();
    const options = {
      client: s.client,
      name: "Server wallets",
      owner: { publicKeyDer: owner.publicKey },
    };
    const first = await createPrivyCantonPolicy(options);
    expect(s.api.calls("POST", /^\/v1\/policies$/u)[0]?.body).toMatchObject({
      owner: { public_key: owner.publicKey },
    });
    await expect(
      createPrivyCantonPolicy({
        ...options,
        owner: { publicKeyDer: unpadded(owner.publicKey) },
      }),
    ).resolves.toEqual(first);
    const second = await createPrivyCantonPolicy({
      ...options,
      owner: { publicKeyDer: other.publicKey },
    });
    expect(second.policyId).not.toBe(first.policyId);
    expect(s.api.calls("POST", /^\/v1\/policies$/u)).toHaveLength(2);
  });

  it("refuses an earlier policy of that name and owner with other rules (never returns a looser one)", async () => {
    const s = await withQuorum();
    const options = {
      client: s.client,
      name: "Acme canton signatures",
      owner: { keyQuorumId: s.keyQuorumId },
    };
    const { policyId } = await createPrivyCantonPolicy(options);
    const stored = s.api.policies.get(policyId)!;
    // Someone removed the deny rule at Privy.
    stored["rules"] = (stored["rules"] as { method: string }[]).filter(
      (rule) => rule.method !== "exportPrivateKey",
    );
    await expect(createPrivyCantonPolicy(options)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      safeContext: { policyId, keyQuorumId: s.keyQuorumId },
    });
    // A window is another rule set too.
    stored["rules"] = undefined;
    await expect(createPrivyCantonPolicy(options)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
    expect(s.api.calls("POST", /^\/v1\/policies$/u)).toHaveLength(1);
  });

  it("bounds names (policy 100, rule 50), refuses a missing deny and a bad owner or window, before any request", async () => {
    const s = await withQuorum();
    const before = s.api.requests.length;
    const base = {
      client: s.client,
      name: "Acme",
      owner: { keyQuorumId: s.keyQuorumId },
    };
    for (const overrides of [
      { name: "x".repeat(101) },
      { name: "" },
      { name: "line\nbreak" },
      { ruleName: "x".repeat(51) },
      { ruleName: "Deny private key export" },
      { denyExport: false },
      { owner: {} },
      { owner: { keyQuorumId: "kq-1", publicKeyDer: "x" } },
      { owner: { publicKeyDer: "AAAA" } },
      { owner: { keyQuorumId: " kq-1" } },
      { validFromMs: 0 },
      { validUntilMs: -1 },
      { validFromMs: 1.5 },
      { validFromMs: 1_700_000_000_000, validUntilMs: 1_700_000_000_500 },
      { validFromMs: 1_700_000_001_000, validUntilMs: 1_700_000_000_000 },
    ]) {
      await expect(
        createPrivyCantonPolicy({ ...base, ...overrides } as never),
        JSON.stringify(overrides),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(s.api.requests).toHaveLength(before);
    // The limits themselves: a 100-character name, its rule name shortened to 50.
    const name = `${"Acme Holdings International ".repeat(3)}signatures`.padEnd(
      100,
      "s",
    );
    await createPrivyCantonPolicy({ ...base, name, denyExport: true });
    const body = s.api.calls("POST", /^\/v1\/policies$/u)[0]?.body;
    const rules = body?.["rules"] as { name: string }[];
    expect(body?.["name"]).toBe(name);
    expect(rules[0]?.name).toBe(name.slice(0, 50).trimEnd());
    expect(rules.every((rule) => rule.name.length <= 50)).toBe(true);
  });

  it("limits signing to a window in Privy's whole seconds", async () => {
    const s = await withQuorum();
    await createPrivyCantonPolicy({
      client: s.client,
      name: "Window",
      owner: { keyQuorumId: s.keyQuorumId },
      validFromMs: 1_700_000_000_001,
      validUntilMs: 1_800_000_000_999,
    });
    const rules = s.api.calls("POST", /^\/v1\/policies$/u)[0]?.body?.[
      "rules"
    ] as { conditions: unknown[] }[];
    expect(rules[0]?.conditions).toEqual([
      { ...always, operator: "gte", value: "1700000001" },
      { ...always, operator: "lt", value: "1800000000" },
    ]);
    expect(rules[1]?.conditions).toEqual([always]);
  });

  it("maps Privy's failures without echoing the app secret", async () => {
    const s = await withQuorum();
    s.api.state.override = (request) =>
      request.path === "/v1/policies"
        ? json(503, { error: `${APP_SECRET} ${BASIC}` })
        : undefined;
    const error = await createPrivyCantonPolicy({
      client: s.client,
      name: "Acme",
      owner: { keyQuorumId: s.keyQuorumId },
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      retryable: true,
      safeContext: { keyQuorumId: s.keyQuorumId, privyStatus: 503 },
    });
    expectNoSecret(error, [APP_SECRET, BASIC]);
  });
});

describe("pregenerateCantonPrivyUserWallet", () => {
  it("creates an unknown email's user without wallets, then its canton wallet owned by the user, and returns it again", async () => {
    const s = await setup();
    const first = await pregenerateCantonPrivyUserWallet({
      client: s.client,
      user: { email: "ada@example.com" },
    });
    expect(first).toEqual({
      userId: "user1",
      walletId: "wallet-2",
      address: s.key.address,
      // The raw Ed25519 key behind Ed25519's 12-byte SPKI prefix (16 base64 characters).
      publicKeyDer: `MCowBQYDK2VwAyEA${s.key.publicKeyDer}`,
    });
    // DevNet refuses wallets on user creation and on pregeneration: the user is created bare, then the wallet is
    // created owned by the user.
    expect(s.api.calls("POST", /^\/v1\/users$/u)[0]?.body).toEqual({
      linked_accounts: [{ type: "email", address: "ada@example.com" }],
    });
    const [created] = s.api.calls("POST", /^\/v1\/wallets$/u);
    expect(created?.body).toEqual({
      chain_type: "canton",
      owner: { user_id: "did:privy:user1" },
    });
    expect(created?.headers.get("privy-idempotency-key")).toMatch(
      /^privy_user_wallet_[A-Za-z0-9_-]{43}$/u,
    );
    for (const user of [
      { email: "ada@example.com" },
      { userId: "user1" },
      { userId: "did:privy:user1" },
    ]) {
      await expect(
        pregenerateCantonPrivyUserWallet({ client: s.client, user }),
      ).resolves.toEqual(first);
    }
    expect(s.api.wallets).toHaveLength(1);
    expect(s.api.calls("POST", /^\/v1\/users$/u)).toHaveLength(1);
    expect(s.api.calls("POST", /^\/v1\/wallets$/u)).toHaveLength(1);
    expect(s.api.calls("POST", /^\/v1\/users\/[^/]+\/wallets$/u)).toHaveLength(
      0,
    );
  });

  it("creates a wallet for an existing user without one, once, with one idempotency key per user", async () => {
    const s = await setup();
    await resolvePrivyUserIds({
      client: s.client,
      emails: ["bob@example.com", "carol@example.com"],
      createMissing: true,
    });
    const options = {
      client: s.client,
      user: { userId: "did:privy:user1" },
      delegatedSigner: { signerId: "kq-app", policyIds: ["policy-x"] },
    };
    const wallet = await pregenerateCantonPrivyUserWallet(options);
    expect(wallet).toMatchObject({ userId: "user1", address: s.key.address });
    const [created] = s.api.calls("POST", /^\/v1\/wallets$/u);
    expect(created?.body).toEqual({
      chain_type: "canton",
      owner: { user_id: "did:privy:user1" },
      additional_signers: [
        { signer_id: "kq-app", override_policy_ids: ["policy-x"] },
      ],
    });
    await expect(pregenerateCantonPrivyUserWallet(options)).resolves.toEqual(
      wallet,
    );
    expect(s.api.wallets).toHaveLength(1);
    // Another user's creation, with the same signer and override, carries another key: the documented derivation.
    await pregenerateCantonPrivyUserWallet({
      ...options,
      user: { userId: "user2" },
    });
    const keys = s.api
      .calls("POST", /^\/v1\/wallets$/u)
      .map((request) => request.headers.get("privy-idempotency-key"));
    expect(keys).toEqual([
      deriveCantonPrivyStableId("privy_user_wallet", [
        "user1",
        "kq-app",
        "policy-x",
      ]),
      deriveCantonPrivyStableId("privy_user_wallet", [
        "user2",
        "kq-app",
        "policy-x",
      ]),
    ]);
  });

  it("reports two wallets when the listing after a creation names another wallet but not the new one", async () => {
    const s = await setup();
    const first = await pregenerateCantonPrivyUserWallet({
      client: s.client,
      user: { email: "ada@example.com" },
    });
    // The fake gives every wallet one key: the existing one gets another address, as a real one has.
    s.api.wallets.find((wallet) => wallet.id === first.walletId)!.address =
      "first-address";
    // Privy's reads lag: the first listing and the user's linked accounts omit the existing wallet, and the listing
    // after the creation names only that one, not the new wallet.
    let listings = 0;
    s.api.state.override = (request) => {
      if (request.method === "GET" && request.path === "/v1/wallets") {
        listings += 1;
        if (listings === 1) return json(200, { data: [], next_cursor: null });
        return json(200, {
          data: s.api.wallets.filter((wallet) => wallet.id === first.walletId),
          next_cursor: null,
        });
      }
      if (
        request.method === "GET" &&
        decodeURIComponent(request.path) === "/v1/users/did:privy:user1"
      ) {
        const account = s.api.accounts.get("did:privy:user1")!;
        return json(200, {
          ...account,
          linked_accounts: account.linked_accounts.filter(
            (entry) => entry["type"] !== "wallet",
          ),
        });
      }
      return undefined;
    };
    // Another signer: another key, so Privy creates a second wallet.
    await expect(
      pregenerateCantonPrivyUserWallet({
        client: s.client,
        user: { userId: "user1" },
        delegatedSigner: { signerId: "kq-app" },
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(s.api.wallets).toHaveLength(2);
  });

  it("replays a creation whose response was lost: the retry sends the same key and returns the one wallet", async () => {
    const s = await setup();
    await resolvePrivyUserIds({
      client: s.client,
      emails: ["bob@example.com"],
      createMissing: true,
    });
    const options = {
      client: s.client,
      user: { userId: "user1" },
      delegatedSigner: { signerId: "kq-app", policyIds: ["policy-x"] },
    };
    // The creation takes effect, but its answer is lost.
    s.api.state.replaceResponse = (request) =>
      request.method === "POST" && request.path === "/v1/wallets"
        ? json(503, { error: "Service unavailable" })
        : undefined;
    await expect(pregenerateCantonPrivyUserWallet(options)).rejects.toThrow(
      CantonPrivyError,
    );
    expect(s.api.wallets).toHaveLength(1);
    const original = s.api.wallets[0]!;
    delete s.api.state.replaceResponse;
    // Privy's reads do not show the new wallet yet: the user's linked accounts and the listing both omit it.
    s.api.state.override = (request) => {
      if (request.method === "GET" && request.path === "/v1/wallets") {
        return json(200, { data: [], next_cursor: null });
      }
      if (
        request.method === "GET" &&
        decodeURIComponent(request.path) === "/v1/users/did:privy:user1"
      ) {
        const account = s.api.accounts.get("did:privy:user1")!;
        return json(200, {
          ...account,
          linked_accounts: account.linked_accounts.filter(
            (entry) => entry["type"] !== "wallet",
          ),
        });
      }
      return undefined;
    };
    const wallet = await pregenerateCantonPrivyUserWallet(options);
    expect(wallet.walletId).toBe(original.id);
    expect(s.api.wallets).toHaveLength(1);
    const keys = s.api
      .calls("POST", /^\/v1\/wallets$/u)
      .map((request) => request.headers.get("privy-idempotency-key"));
    expect(keys).toHaveLength(2);
    expect(keys[0]).toMatch(/^privy_user_wallet_[A-Za-z0-9_-]{43}$/u);
    expect(keys[1]).toBe(keys[0]);
  });

  it("refuses a user whose canton wallet is archived, never creating a replacement", async () => {
    const s = await setup();
    const first = await pregenerateCantonPrivyUserWallet({
      client: s.client,
      user: { email: "ada@example.com" },
    });
    // Archived, and still among the user's linked accounts (as Privy may keep it).
    s.api.wallets.find((wallet) => wallet.id === first.walletId)!.archived_at =
      1_700_000_000_500;
    const refused = await pregenerateCantonPrivyUserWallet({
      client: s.client,
      user: { userId: "user1" },
    }).catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(CantonPrivyError);
    expect(refused).toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      safeContext: { walletId: first.walletId },
    });
    // One creation only: the first.
    expect(s.api.calls("POST", /^\/v1\/wallets$/u)).toHaveLength(1);
    expect(s.api.wallets).toHaveLength(1);
    // Restored in Privy, it is the user's wallet again.
    delete (
      s.api.wallets.find((wallet) => wallet.id === first.walletId) as {
        archived_at?: unknown;
      }
    ).archived_at;
    await expect(
      pregenerateCantonPrivyUserWallet({
        client: s.client,
        user: { userId: "user1" },
      }),
    ).resolves.toEqual(first);
  });

  it("finds a wallet Privy's listing names though the linked accounts do not", async () => {
    const s = await setup();
    const created = await pregenerateCantonPrivyUserWallet({
      client: s.client,
      user: { email: "ada@example.com" },
    });
    const account = s.api.accounts.get("did:privy:user1")!;
    account.linked_accounts.splice(
      account.linked_accounts.findIndex((entry) => entry["type"] === "wallet"),
      1,
    );
    await expect(
      pregenerateCantonPrivyUserWallet({
        client: s.client,
        user: { userId: "user1" },
      }),
    ).resolves.toEqual(created);
    expect(s.api.wallets).toHaveLength(1);
  });

  it("refuses an existing wallet without the requested signer or with another override, and two wallets", async () => {
    const s = await setup();
    const created = await pregenerateCantonPrivyUserWallet({
      client: s.client,
      user: { email: "ada@example.com" },
    });
    await expect(
      pregenerateCantonPrivyUserWallet({
        client: s.client,
        user: { userId: created.userId },
        delegatedSigner: { signerId: "kq-app" },
      }),
    ).rejects.toMatchObject({
      code: "SIGNER_NOT_GRANTED",
      safeContext: { walletId: created.walletId, keyQuorumId: "kq-app" },
    });
    s.api.wallets[0]!.additional_signers = [
      { signer_id: "kq-app", override_policy_ids: ["policy-other"] },
    ];
    await expect(
      pregenerateCantonPrivyUserWallet({
        client: s.client,
        user: { userId: created.userId },
        delegatedSigner: { signerId: "kq-app", policyIds: ["policy-x"] },
      }),
    ).rejects.toMatchObject({ code: "WALLET_POLICY_MISMATCH" });
    await expect(
      pregenerateCantonPrivyUserWallet({
        client: s.client,
        user: { userId: created.userId },
        delegatedSigner: { signerId: "kq-app", policyIds: ["policy-other"] },
      }),
    ).resolves.toEqual(created);

    // A second canton wallet (made elsewhere): the SDK never picks one.
    const second = { ...s.api.wallets[0]!, id: "wallet-99", address: "1220ff" };
    s.api.wallets.push(second);
    s.api.walletUsers.set(second.id, "did:privy:user1");
    await expect(
      pregenerateCantonPrivyUserWallet({
        client: s.client,
        user: { userId: created.userId },
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
  });

  it("refuses bad input before any request", async () => {
    const s = await setup();
    for (const options of [
      { user: {} },
      { user: { userId: "" } },
      { user: { userId: "did:privy:" } },
      { user: { userId: "a/b" } },
      { user: { email: "not an email" } },
      { user: { email: "a@b", userId: "x" } },
      { user: { email: "a@b" }, delegatedSigner: { signerId: "" } },
      {
        user: { email: "a@b" },
        delegatedSigner: { signerId: "kq", policyIds: ["p1", "p2"] },
      },
    ]) {
      await expect(
        pregenerateCantonPrivyUserWallet({
          client: s.client,
          ...options,
        } as never),
        JSON.stringify(options),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(s.api.requests).toHaveLength(0);
  });
});

describe("resolvePrivyUserIds", () => {
  it("maps known emails to canonical user IDs, leaves unknown ones out, and creates them on request", async () => {
    const s = await setup();
    const created = await resolvePrivyUserIds({
      client: s.client,
      emails: ["ada@example.com"],
      createMissing: true,
    });
    expect([...created]).toEqual([["ada@example.com", "user1"]]);
    const resolved = await resolvePrivyUserIds({
      client: s.client,
      emails: ["ada@example.com", "bob@example.com"],
    });
    expect([...resolved]).toEqual([["ada@example.com", "user1"]]);
    expect(s.api.calls("POST", /^\/v1\/users$/u)).toHaveLength(1);
    await expect(
      resolvePrivyUserIds({
        client: s.client,
        emails: ["a@b", "a@b"],
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
  });
});

describe("listPrivyCantonWallets", () => {
  it("lists a user's canton wallets a page at a time, each key checked against its address", async () => {
    const s = await setup();
    const created = await pregenerateCantonPrivyUserWallet({
      client: s.client,
      user: { email: "ada@example.com" },
    });
    await expect(
      listPrivyCantonWallets({ client: s.client, owner: { userId: "user1" } }),
    ).resolves.toEqual({
      wallets: [
        {
          walletId: created.walletId,
          address: created.address,
          publicKeyDer: created.publicKeyDer,
          archived: false,
        },
      ],
    });
    expect(
      s.api
        .calls("GET", /^\/v1\/wallets$/u)
        .at(-1)
        ?.search.get("user_id"),
    ).toBe("did:privy:user1");
  });

  it("lists by an authorization key in canonical form, and refuses a key that is not P-256 before any request", async () => {
    const s = await setup();
    const key = await generateP256KeyPair();
    const unpadded = key.publicKey.replace(/=+$/u, "");
    await expect(
      listPrivyCantonWallets({
        client: s.client,
        owner: { publicKeyDer: unpadded },
      }),
    ).resolves.toEqual({ wallets: [] });
    expect(
      s.api
        .calls("GET", /^\/v1\/wallets$/u)
        .at(-1)
        ?.search.get("authorization_key"),
    ).toBe(key.publicKey);
    const before = s.api.requests.length;
    for (const publicKeyDer of ["", "not base64!", "AAAA", 42]) {
      await expect(
        listPrivyCantonWallets({
          client: s.client,
          owner: { publicKeyDer } as never,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(s.api.requests).toHaveLength(before);
  });
});

describe("createPrivyNodeOrganizationQuorum with key members", () => {
  it("creates a quorum of users and keys, and resumes with it when the keys match exactly", async () => {
    const s = await setup();
    const app = await generateP256KeyPair();
    const other = await generateP256KeyPair();
    const options = {
      client: s.client,
      userIds: ["did:privy:alice", "did:privy:bob"],
      includeAppKey: { publicKeyDer: app.publicKey },
      threshold: 2,
      organizationId: "org-keys",
      displayName: "Acme",
      policyName: "Acme canton signatures",
    };
    const created = await createPrivyNodeOrganizationQuorum(options);
    expect(created.keyQuorum).toMatchObject({
      threshold: 2,
      authorizationPublicKeysDer: [app.publicKey],
    });
    expect(s.api.policies.get(created.policyId)).toMatchObject({
      owner_id: created.keyQuorum.keyQuorumId,
    });
    // Resuming no longer refuses keys: it compares them.
    await expect(
      createPrivyNodeOrganizationQuorum({
        ...options,
        keyQuorumId: created.keyQuorum.keyQuorumId,
      }),
    ).resolves.toEqual(created);
    await expect(
      createPrivyNodeOrganizationQuorum({
        ...options,
        includeAppKey: { publicKeyDer: other.publicKey },
        keyQuorumId: created.keyQuorum.keyQuorumId,
      }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
    // Threshold up to users plus keys.
    await expect(
      createPrivyNodeOrganizationQuorum({ ...options, threshold: 4 }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(s.api.policies.size).toBe(1);
  });
});
