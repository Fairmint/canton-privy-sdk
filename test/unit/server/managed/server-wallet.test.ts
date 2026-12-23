/**
 * `server.serverWallet(spec)`: the managed quick start (the app's key passed once, to `privyServerWallets`), and the
 * `delegated` kind (the user's own wallet with the app's key quorum as its signer), checked exactly, over a real
 * `PrivyClient` and the fake Privy API in its live shape.
 */
import { createPrivateKey, sign } from "node:crypto";

import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import {
  CantonPrivyError,
  type Cip103Account,
  type Cip103Command,
} from "../../../../src/index.js";
import {
  createPrivyKeyQuorum,
  pregenerateCantonPrivyUserWallet,
  privyNodeAuthorizationKey,
  privyServerWallets,
  type CantonPrivyAuthorizationKey,
} from "../../../../src/privy-node.js";
import {
  allowChoices,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  TOKEN_WALLET_ACTIONS,
  type CantonPrivyServerWalletAdapter,
  type CantonPrivyServerWalletSpec,
  type PrivyServerWalletPolicy,
} from "../../../../src/server.js";
import { assertDelegatedWallet } from "../../../../src/server/managed/delegated.js";
import type { PrivyUserWalletRecord } from "../../../../src/server/managed/types.js";
import {
  resolveManagedWallet,
  validateManagedSpec,
} from "../../../../src/server/managed/wallet.js";
import {
  AUDIENCE,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  NETWORK_ID,
  SECRET,
  SYNCHRONIZER,
  type TestAuth,
} from "../../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
} from "../../../support/privy-api.js";

const caller = (account: Cip103Account): TestAuth => ({
  type: "managed",
  publicKeyDer: account.publicKeyDer,
});

const mintOfferAccept: Cip103Command = {
  ExerciseCommand: {
    templateId:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
    contractId:
      "00d100000000000000000000000000000000000000000000000000000000000000",
    choice: "MintOffer_Accept",
    choiceArgument: {
      extraArgs: { context: { values: {} }, meta: { values: {} } },
    },
  },
};

function allowPolicy(
  overrides: Partial<PrivyServerWalletPolicy> = {},
): PrivyServerWalletPolicy {
  return {
    id: "treasury-v1",
    privyPolicyIds: ["policy-1"],
    authorize: vi.fn<PrivyServerWalletPolicy["authorize"]>(async () => ({
      allow: true,
      decisionId: "decision-1",
    })),
    ...overrides,
  };
}

/** The server over the fake Privy API, with `privyServerWallets` as its `privy` option. */
async function setup(
  keyOf: (
    privateKey: string,
    publicKeyDer: string,
  ) => CantonPrivyAuthorizationKey = (key) => key,
  options: { readonly ttlMs?: number } = {},
) {
  const key = await createEd25519Key("treasury");
  const api = createFakePrivyApi(key);
  const client = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  });
  const app = await generateP256KeyPair();
  const appKey = await privyNodeAuthorizationKey({
    keyRef: "any",
    privateKey: app.privateKey,
  });
  const ledger = createTestLedger();
  const parties = createTestPartyLedger();
  /** A server over the same Privy app and participant with another `privy` option (a later deploy of the app). */
  const deploy = (privy: CantonPrivyServerWalletAdapter) =>
    createCantonPrivyServer<TestAuth>({
      audience: AUDIENCE,
      networkId: NETWORK_ID,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ledger,
      parties,
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        commands: allowChoices(Object.values(TOKEN_WALLET_ACTIONS)),
      },
      synchronizerId: SYNCHRONIZER,
      privy,
      ...options,
    });
  const server = await deploy(
    privyServerWallets(client, {
      authorizationKey: keyOf(app.privateKey, appKey.publicKeyDer),
    }),
  );
  const rawSigns = () => api.calls("POST", /\/raw_sign$/u);
  return { key, api, client, app, appKey, ledger, server, deploy, rawSigns };
}

describe("server.serverWallet(spec): a server wallet", () => {
  it("runs the quick start with the key given once: the owner is the app's key, derived internally", async () => {
    const s = await setup();
    // The quick start: the adapter carries the key; the spec names the resource and the policy only.
    const treasury = s.server.serverWallet({
      resourceKey: "devnet/treasury",
      policy: allowPolicy(),
      auth: caller,
    });
    const { partyId } = await treasury.onboard({
      partyHint: "treasury",
      create: true,
    });
    const provider = await treasury.provider({ partyId });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferAccept], commandId: "cmd-1" },
      }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });

    expect(partyId).toBe(s.key.partyId);
    const [created] = s.api.calls("POST", /^\/v1\/wallets$/u);
    expect(created?.body).toMatchObject({
      chain_type: "canton",
      owner: { public_key: s.appKey.publicKeyDer },
      display_name: "Canton server wallet",
      policy_ids: ["policy-1"],
    });
    expect(s.rawSigns()).toHaveLength(2);
  });

  it("accepts the server's own ttlMs by default, and a shorter maxPreparedTtlMs still refuses it", async () => {
    const s = await setup(undefined, { ttlMs: 15 * 60_000 });
    const treasury = s.server.serverWallet({
      resourceKey: "devnet/treasury",
      policy: allowPolicy(),
      auth: caller,
    });
    await expect(
      treasury.onboard({
        partyHint: "treasury",
        create: true,
        maxPreparedTtlMs: 5 * 60_000,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    const { partyId } = await treasury.onboard({
      partyHint: "treasury",
      create: true,
    });
    const request = {
      method: "prepareExecuteAndWait",
      params: { commands: [mintOfferAccept], commandId: "cmd-1" },
    };
    const strict = await treasury.provider({
      partyId,
      maxPreparedTtlMs: 5 * 60_000,
    });
    await expect(strict.request(request)).rejects.toThrow();
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    const provider = await treasury.provider({ partyId });
    await expect(provider.request(request)).resolves.toMatchObject({
      tx: { status: "executed" },
    });
  });

  it("recovers the key's hosted party without a partyHint, and never creates a wallet by default", async () => {
    const s = await setup();
    const spec = {
      resourceKey: "devnet/treasury",
      policy: allowPolicy(),
      auth: caller,
    };
    await expect(s.server.serverWallet(spec).onboard({})).rejects.toMatchObject(
      { code: "MANAGED_WALLET_REQUIRES_RECOVERY" },
    );
    expect(s.api.calls("POST", /^\/v1\/wallets$/u)).toHaveLength(0);

    await s.server
      .serverWallet(spec)
      .onboard({ partyHint: "treasury", create: true });
    const signs = s.rawSigns().length;
    await expect(
      s.server.serverWallet(spec).onboard({}),
    ).resolves.toMatchObject({
      partyId: s.key.partyId,
      walletKind: "server",
      outcome: "recovered",
    });
    expect(s.rawSigns()).toHaveLength(signs);
  });

  it("refuses a spec without auth, or with a key, a quorum, another network or an unknown field before Privy is asked", async () => {
    const s = await setup();
    const policy = allowPolicy();
    for (const spec of [
      { resourceKey: "r", policy },
      { resourceKey: "r", policy, auth: undefined },
      { resourceKey: "r", policy, auth: caller, authorizationKey: s.appKey },
      { resourceKey: "r", policy, auth: caller, privy: {} },
      {
        resourceKey: "r",
        policy,
        auth: caller,
        keyQuorum: {
          keyQuorumId: "kq",
          threshold: 1,
          userIds: ["alice"],
          authorizationPublicKeysDer: [],
        },
      },
      { resourceKey: "r", policy, auth: caller, networkId: "canton:mainnet" },
      { resourceKey: "r", policy, auth: caller, kind: "user" },
    ]) {
      expect(() =>
        s.server.serverWallet(
          spec as unknown as CantonPrivyServerWalletSpec<TestAuth>,
        ),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    }
    await expect(
      s.server
        .serverWallet({ resourceKey: "r", policy, auth: caller })
        .onboard({ allowCreate: true } as never),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    // The caller is the spec's, never an option of a call.
    await expect(
      s.server
        .serverWallet({ resourceKey: "r", policy, auth: caller })
        .onboard({ caller, create: true } as never),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      s.server
        .serverWallet({
          resourceKey: "r",
          policy,
          auth: caller,
          networkId: NETWORK_ID,
        })
        .onboard({ create: "yes" as never }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(s.api.requests).toHaveLength(0);
  });

  it("takes a KMS key that signs for its public key, and refuses one without it or signing for another, never quoting the key", async () => {
    const kms = (privateKey: string) => async (payload: Uint8Array) =>
      sign("sha256", payload, {
        key: createPrivateKey({
          key: Buffer.from(privateKey, "base64"),
          format: "der",
          type: "pkcs8",
        }),
        dsaEncoding: "der",
      }).toString("base64");
    const withKey = await setup((key, publicKeyDer) => ({
      sign: kms(key),
      publicKeyDer,
    }));
    await expect(
      withKey.server
        .serverWallet({
          resourceKey: "devnet/kms",
          policy: allowPolicy(),
          auth: caller,
        })
        .onboard({ partyHint: "kms", create: true }),
    ).resolves.toMatchObject({ partyId: `kms::${withKey.key.fingerprint}` });
    // The wallet is created for the KMS key's public key.
    expect(
      withKey.api.calls("POST", /^\/v1\/wallets$/u)[0]?.body,
    ).toMatchObject({ owner: { public_key: withKey.appKey.publicKeyDer } });

    const stranger = await generateP256KeyPair();
    const notDer =
      "The KMS authorization key's sign() must return a base64 DER ECDSA signature.";
    for (const [keyOf, message] of [
      [
        () => ({ sign: kms(stranger.privateKey) }),
        "A KMS authorization key needs its publicKeyDer (P-256 SPKI DER base64) for server, organization and delegated wallets.",
      ],
      // Signs with another key than the one it names: Privy would create a wallet nobody can sign for.
      [
        (_key: string, publicKeyDer: string) => ({
          sign: kms(stranger.privateKey),
          publicKeyDer,
        }),
        "The KMS authorization key's sign() does not sign for its publicKeyDer.",
      ],
      [
        (_key: string, publicKeyDer: string) => ({
          sign: async () => "MEUCIQ",
          publicKeyDer,
        }),
        notDer,
      ],
      // The right signature, as the raw 64 bytes some KMS clients return.
      [
        (key: string, publicKeyDer: string) => ({
          sign: async (payload: Uint8Array) =>
            sign("sha256", payload, {
              key: createPrivateKey({
                key: Buffer.from(key, "base64"),
                format: "der",
                type: "pkcs8",
              }),
              dsaEncoding: "ieee-p1363",
            }).toString("base64"),
          publicKeyDer,
        }),
        notDer,
      ],
      [
        (_key: string, publicKeyDer: string) => ({
          sign: async () => new Uint8Array(70) as unknown as string,
          publicKeyDer,
        }),
        notDer,
      ],
      [
        (key: string) => ({ sign: kms(key), publicKeyDer: "not-a-key" }),
        "The KMS authorization key's publicKeyDer must be a P-256 SPKI public key (DER base64).",
      ],
    ] as const) {
      const env = await setup(keyOf);
      const wallet = env.server.serverWallet({
        resourceKey: "devnet/kms",
        policy: allowPolicy(),
        auth: caller,
      });
      const refused = await wallet
        .onboard({ partyHint: "kms", create: true })
        .catch((error: unknown) => error);
      expect(refused).toBeInstanceOf(CantonPrivyError);
      expect(refused).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        message,
        retryable: false,
      });
      const text = JSON.stringify(refused) + String(refused);
      expect(text).not.toContain(env.appKey.publicKeyDer);
      expect(text).not.toContain(env.app.privateKey);
      expect(env.api.requests).toHaveLength(0);
    }

    // A failing KMS is asked again on the next call, not cached as a refusal.
    let down = true;
    const flaky = await setup((key, publicKeyDer) => ({
      sign: async (payload) => {
        if (down) throw new Error(`kms down for ${publicKeyDer}`);
        return kms(key)(payload);
      },
      publicKeyDer,
    }));
    const wallet = flaky.server.serverWallet({
      resourceKey: "devnet/kms",
      policy: allowPolicy(),
      auth: caller,
    });
    const failing = await wallet
      .onboard({ partyHint: "kms", create: true })
      .catch((error: unknown) => error);
    expect(failing).toMatchObject({
      code: "AUTHORIZATION_KEY_UNAVAILABLE",
      message: "The Privy authorization key could not sign the request.",
      retryable: true,
    });
    expect((failing as Error).cause).toBeUndefined();
    expect(JSON.stringify(failing)).not.toContain("kms down");
    down = false;
    await expect(
      wallet.onboard({ partyHint: "kms", create: true }),
    ).resolves.toMatchObject({ partyId: `kms::${flaky.key.fingerprint}` });
  });
});

/** A user with a pregenerated canton wallet whose signer is the app's key quorum (or none). */
async function delegatedSetup(
  options: {
    readonly signer?: false;
    readonly overridePolicyIds?: string[];
    readonly ttlMs?: number;
  } = {},
) {
  const s = await setup(
    undefined,
    options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {},
  );
  const quorum = await createPrivyKeyQuorum({
    client: s.client,
    userIds: [],
    includeAppKey: { publicKeyDer: s.appKey.publicKeyDer },
    threshold: 1,
    displayName: "App signer",
  });
  const wallet = await pregenerateCantonPrivyUserWallet({
    client: s.client,
    user: { email: "ada@example.com" },
    ...(options.signer === false
      ? {}
      : {
          delegatedSigner: {
            signerId: quorum.keyQuorumId,
            ...(options.overridePolicyIds
              ? { policyIds: options.overridePolicyIds }
              : {}),
          },
        }),
  });
  const policy = {
    id: "delegated-v1",
    authorize: vi.fn<PrivyServerWalletPolicy["authorize"]>(async () => ({
      allow: true,
      decisionId: "decision-1",
    })),
  };
  const spec = {
    kind: "delegated" as const,
    userId: `did:privy:${wallet.userId}`,
    address: wallet.address,
    signer: { keyQuorumId: quorum.keyQuorumId },
    policy,
    auth: caller,
  };
  return { ...s, quorum, wallet, policy, spec };
}

describe("server.serverWallet(spec): a delegated wallet", () => {
  it("onboards the user's party and transacts through the managed path, the policy asked before each signature", async () => {
    const d = await delegatedSetup();
    const delegated = d.server.serverWallet(d.spec);
    const onboarded = await delegated.onboard({ partyHint: "ada" });
    expect(onboarded).toMatchObject({
      walletKind: "delegated",
      partyId: `ada::${d.key.fingerprint}`,
      outcome: "created",
    });
    const provider = await delegated.provider({ partyId: onboarded.partyId });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferAccept], commandId: "cmd-1" },
      }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    expect(d.policy.authorize).toHaveBeenCalledTimes(2);
    expect(
      d.policy.authorize.mock.calls.map(([intent]) => intent.kind),
    ).toEqual(["party", "transaction"]);
    // Privy's listing of the user's wallets, by did:privy:, archived ones included.
    const listing = d.api.calls("GET", /^\/v1\/wallets$/u).at(-1);
    expect(listing?.search.get("user_id")).toBe(`did:privy:${d.wallet.userId}`);
    expect(listing?.search.get("chain_type")).toBe("canton");
    expect(listing?.search.get("include_archived")).toBe("true");
    expect(d.rawSigns()).toHaveLength(2);
    // A delegated wallet signs no message unless the app allows it.
    await expect(
      provider.request({
        method: "signMessage",
        params: { message: "hello delegated" },
      }),
    ).rejects.toMatchObject({ code: -32602 });

    // The party is recovered by key alone, with nothing signed.
    await expect(delegated.onboard({})).resolves.toMatchObject({
      walletKind: "delegated",
      outcome: "recovered",
    });
    expect(d.rawSigns()).toHaveLength(2);
  });

  it("accepts the server's own ttlMs by default", async () => {
    const d = await delegatedSetup({ ttlMs: 15 * 60_000 });
    const delegated = d.server.serverWallet(d.spec);
    const { partyId } = await delegated.onboard({ partyHint: "ada" });
    const provider = await delegated.provider({ partyId });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferAccept], commandId: "cmd-1" },
      }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
  });

  it("asks the policy before Privy: a denial signs nothing", async () => {
    const d = await delegatedSetup();
    d.policy.authorize.mockResolvedValue({ allow: false, reason: "no" });
    await expect(
      d.server.serverWallet(d.spec).onboard({ partyHint: "ada" }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(d.rawSigns()).toHaveLength(0);
  });

  it("refuses a wallet without the app's signer, or whose signer has another override policy", async () => {
    const none = await delegatedSetup({ signer: false });
    await expect(
      none.server.serverWallet(none.spec).onboard({ partyHint: "ada" }),
    ).rejects.toMatchObject({
      code: "SIGNER_NOT_GRANTED",
      safeContext: { keyQuorumId: none.quorum.keyQuorumId },
    });

    const overridden = await delegatedSetup({ overridePolicyIds: ["pol-x"] });
    // None configured: any override is refused.
    await expect(
      overridden.server
        .serverWallet(overridden.spec)
        .onboard({ partyHint: "ada" }),
    ).rejects.toMatchObject({ code: "WALLET_POLICY_MISMATCH" });
    // Another configured.
    await expect(
      overridden.server
        .serverWallet({
          ...overridden.spec,
          signer: {
            keyQuorumId: overridden.quorum.keyQuorumId,
            policyIds: ["pol-y"],
          },
        })
        .onboard({ partyHint: "ada" }),
    ).rejects.toMatchObject({ code: "WALLET_POLICY_MISMATCH" });
    // Exactly the configured one.
    await expect(
      overridden.server
        .serverWallet({
          ...overridden.spec,
          signer: {
            keyQuorumId: overridden.quorum.keyQuorumId,
            policyIds: ["pol-x"],
          },
        })
        .onboard({ partyHint: "ada" }),
    ).resolves.toMatchObject({ walletKind: "delegated" });
    for (const env of [none, overridden]) {
      expect(env.policy.authorize).toHaveBeenCalledTimes(
        env === overridden ? 1 : 0,
      );
    }
  });

  it("refuses another user's wallet, an unknown address, and exported, imported, derived or archived keys", async () => {
    const d = await delegatedSetup();
    const other = await createEd25519Key("other");
    // Ownership is Privy's listing of that user's wallets (Privy filters by user_id; its wallet names no user).
    await expect(
      d.server
        .serverWallet({ ...d.spec, userId: "did:privy:someone-else" })
        .onboard({ partyHint: "ada" }),
    ).rejects.toMatchObject({ code: "NO_CANTON_WALLET" });
    await expect(
      d.server
        .serverWallet({ ...d.spec, address: other.address })
        .onboard({ partyHint: "ada" }),
    ).rejects.toMatchObject({ code: "NO_CANTON_WALLET" });

    const stored = d.api.wallets[0] as unknown as Record<string, unknown>;
    for (const [field, value] of [
      ["exported_at", 1],
      ["imported_at", 1],
      ["parent_wallet_id", "wallet-root"],
      ["archived_at", 1],
    ] as const) {
      stored[field] = value;
      await expect(
        d.server.serverWallet(d.spec).provider({ partyId: d.key.partyId }),
      ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
      stored[field] = null;
    }
    // An owner quorum Privy names is read: the user alone passes, anyone else is refused.
    for (const [userIds, refused] of [
      [[`did:privy:${d.wallet.userId}`], false],
      [[`did:privy:${d.wallet.userId}`, "did:privy:eve"], true],
    ] as const) {
      d.api.quorums.set("kq-owner", {
        id: "kq-owner",
        authorization_keys: [],
        authorization_threshold: 1,
        display_name: null,
        user_ids: [...userIds],
      });
      stored["owner_id"] = "kq-owner";
      const opened = d.server
        .serverWallet(d.spec)
        .provider({ partyId: d.key.partyId });
      if (refused) {
        await expect(opened).rejects.toMatchObject({
          code: "WALLET_OWNERSHIP_MISMATCH",
        });
      } else {
        await expect(opened).resolves.toBeDefined();
      }
    }
    expect(d.policy.authorize).not.toHaveBeenCalled();
    expect(d.rawSigns()).toHaveLength(0);
  });

  it("refuses a malformed spec, create: true and a mismatched party before Privy is asked", async () => {
    const d = await delegatedSetup();
    const before = d.api.requests.length;
    const other = await createEd25519Key("other");
    for (const spec of [
      { ...d.spec, address: "not-an-address" },
      { ...d.spec, userId: "did:privy:" },
      { ...d.spec, userId: "a/b" },
      { ...d.spec, signer: { keyQuorumId: "" } },
      {
        ...d.spec,
        signer: { keyQuorumId: d.quorum.keyQuorumId, policyIds: ["a", "b"] },
      },
      { ...d.spec, signer: { keyQuorumId: "kq", extra: 1 } },
      { ...d.spec, resourceKey: "r" },
      { ...d.spec, networkId: "canton:mainnet" },
      { ...d.spec, auth: undefined },
    ]) {
      expect(() =>
        d.server.serverWallet(
          spec as unknown as CantonPrivyServerWalletSpec<TestAuth>,
        ),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    }
    expect(() =>
      d.server.serverWallet({
        ...d.spec,
        policy: { id: "p" } as never,
      }),
    ).toThrow(
      expect.objectContaining({ code: "MANAGED_POLICY_INVALID" }) as Error,
    );
    const delegated = d.server.serverWallet(d.spec);
    await expect(
      delegated.onboard({ partyHint: "ada", create: true }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      delegated.onboard({ partyHint: "a::b" }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(d.api.requests).toHaveLength(before);
    await expect(
      delegated.provider({ partyId: other.partyId }),
    ).rejects.toMatchObject({ code: "WALLET_PUBLIC_KEY_MISMATCH" });
    expect(d.rawSigns()).toHaveLength(0);
  });
});

describe("assertDelegatedWallet", () => {
  const base = async () => {
    const key = await createEd25519Key("ada");
    const record: PrivyUserWalletRecord = {
      walletId: "w-1",
      address: key.address,
      publicKeyDer: key.publicKeyDer,
      additionalSigners: [{ signerId: "kq-app", overridePolicyIds: [] }],
    };
    const spec = {
      userId: "ada",
      address: key.address,
      signerId: "kq-app",
      policyIds: [] as string[],
    };
    return { key, record, spec };
  };

  it("accepts the user's wallet with or without the user's own owner quorum (named in either id form)", async () => {
    const { record, spec } = await base();
    expect(() => assertDelegatedWallet(record, spec)).not.toThrow();
    for (const userId of ["did:privy:ada", "ada"]) {
      expect(() =>
        assertDelegatedWallet(
          {
            ...record,
            ownerKeyQuorum: {
              keyQuorumId: "kq-user",
              threshold: 1,
              userIds: [userId],
              authorizationPublicKeysDer: [],
              nestedKeyQuorumIds: [],
            },
          },
          spec,
        ),
      ).not.toThrow();
    }
  });

  it("refuses each case with its own code", async () => {
    const { record, spec } = await base();
    const other = await createEd25519Key("other");
    const owner = {
      keyQuorumId: "kq-user",
      threshold: 1,
      userIds: ["did:privy:ada"],
      authorizationPublicKeysDer: [] as string[],
      nestedKeyQuorumIds: [] as string[],
    };
    const cases: [PrivyUserWalletRecord, string][] = [
      [
        { ...record, ownerKeyQuorum: { ...owner, userIds: ["did:privy:eve"] } },
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        {
          ...record,
          ownerKeyQuorum: {
            ...owner,
            userIds: ["did:privy:ada", "did:privy:eve"],
          },
        },
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        {
          ...record,
          ownerKeyQuorum: {
            ...owner,
            authorizationPublicKeysDer: ["MFkw"],
          },
        },
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        { ...record, ownerKeyQuorum: { ...owner, nestedKeyQuorumIds: ["kq"] } },
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        { ...record, publicKeyDer: other.publicKeyDer },
        "WALLET_PUBLIC_KEY_MISMATCH",
      ],
      [{ ...record, address: other.address }, "WALLET_PUBLIC_KEY_MISMATCH"],
      [{ ...record, publicKeyDer: "not-a-key" }, "WALLET_PUBLIC_KEY_MISMATCH"],
      [
        {
          ...record,
          additionalSigners: [{ signerId: "kq-other", overridePolicyIds: [] }],
        },
        "SIGNER_NOT_GRANTED",
      ],
      [{ ...record, additionalSigners: [] }, "SIGNER_NOT_GRANTED"],
      [
        {
          ...record,
          additionalSigners: [
            { signerId: "kq-app", overridePolicyIds: ["pol-x"] },
          ],
        },
        "WALLET_POLICY_MISMATCH",
      ],
    ];
    for (const [candidate, code] of cases) {
      expect(() => assertDelegatedWallet(candidate, spec)).toThrow(
        expect.objectContaining({ code }) as Error,
      );
    }
    expect(() =>
      assertDelegatedWallet(record, { ...spec, policyIds: ["pol-x"] }),
    ).toThrow(
      expect.objectContaining({ code: "WALLET_POLICY_MISMATCH" }) as Error,
    );
  });
});

describe("moving to a new authorization key (previousAuthorizationKeys)", () => {
  /** The next deploy after `s`: a new current key, with `s`'s key as the previous one unless `listed` is false. */
  async function rotated(
    s: Pick<Awaited<ReturnType<typeof setup>>, "app" | "client" | "deploy">,
    listed = true,
  ) {
    const next = await generateP256KeyPair();
    const adapter = privyServerWallets(s.client, {
      authorizationKey: next.privateKey,
      ...(listed ? { previousAuthorizationKeys: [s.app.privateKey] } : {}),
    });
    const previousKeys = vi.fn(
      async () => (await adapter.previousAuthorizationKeys?.({})) ?? [],
    );
    const privy = { ...adapter, previousAuthorizationKeys: previousKeys };
    return { next, privy, previousKeys, server: await s.deploy(privy) };
  }
  const spec = (resourceKey = "devnet/treasury") => ({
    resourceKey,
    policy: allowPolicy(),
    auth: caller,
  });
  const pay = async (
    wallet: ReturnType<
      Awaited<ReturnType<typeof setup>>["server"]["serverWallet"]
    >,
    partyId: string,
    commandId: string,
  ) =>
    (await wallet.provider({ partyId })).request({
      method: "prepareExecuteAndWait",
      params: { commands: [mintOfferAccept], commandId },
    });
  /** Privy's owner move: the wallet belongs to a new quorum of the new key alone. */
  const moveWallets = (
    s: Pick<Awaited<ReturnType<typeof setup>>, "api">,
    publicKey: string,
  ) => {
    for (const wallet of s.api.wallets) {
      const owner = s.api.quorums.get(wallet.owner_id ?? "");
      if (!owner) throw new Error("no owner");
      s.api.quorums.set("quorum-moved", {
        ...owner,
        id: "quorum-moved",
        authorization_keys: [{ public_key: publicKey, display_name: null }],
      });
      wallet.owner_id = "quorum-moved";
    }
  };

  it("signs with the previous key while it owns the wallet, and with the new one after the move, without a restart", async () => {
    const s = await setup();
    const { partyId } = await s.server
      .serverWallet(spec())
      .onboard({ partyHint: "treasury", create: true });
    const { next, server, previousKeys } = await rotated(s);
    const treasury = server.serverWallet(spec());
    // The fake Privy accepts a raw sign only with a signature of the wallet's owner.
    await expect(pay(treasury, partyId, "cmd-1")).resolves.toMatchObject({
      tx: { status: "executed" },
    });
    await expect(treasury.onboard({})).resolves.toMatchObject({ partyId });
    await expect(treasury.signer()).resolves.toBeDefined();
    expect(previousKeys).toHaveBeenCalled();

    moveWallets(s, next.publicKey);
    previousKeys.mockClear();
    await expect(pay(treasury, partyId, "cmd-2")).resolves.toMatchObject({
      tx: { status: "executed" },
    });
    expect(previousKeys).not.toHaveBeenCalled();
    // The old deploy no longer owns it.
    await expect(
      s.server.serverWallet(spec()).provider({ partyId }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
  });

  it("signs with the previous key while the new KMS key cannot sign, and refuses what needs the new one", async () => {
    const s = await setup();
    const { partyId } = await s.server
      .serverWallet(spec())
      .onboard({ partyHint: "treasury", create: true });
    const next = await generateP256KeyPair();
    const server = await s.deploy(
      privyServerWallets(s.client, {
        authorizationKey: {
          sign: async () => {
            throw new Error("kms down");
          },
          publicKeyDer: next.publicKey,
        },
        previousAuthorizationKeys: [s.app.privateKey],
      }),
    );
    await expect(
      pay(server.serverWallet(spec()), partyId, "cmd-1"),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    const keyDown = { code: "AUTHORIZATION_KEY_UNAVAILABLE", retryable: true };
    await expect(
      server
        .serverWallet(spec("devnet/new"))
        .onboard({ partyHint: "new", create: true }),
    ).rejects.toMatchObject(keyDown);
    moveWallets(s, next.publicKey);
    await expect(
      server.serverWallet(spec()).provider({ partyId }),
    ).rejects.toMatchObject(keyDown);
  });

  it("takes the wallet an instance with a previous key created at the same time", async () => {
    const s = await setup();
    const { privy } = await rotated(s);
    // The first lookup finds nothing, and the other instance creates it meanwhile: Privy then answers 400 to the same
    // idempotency key with another owner.
    const server = await s.deploy({
      ...privy,
      createWallet: async (input) => {
        await s.server.serverWallet(spec()).onboard({
          partyHint: "treasury",
          create: true,
        });
        return privy.createWallet(input);
      },
    });
    await expect(
      server
        .serverWallet(spec())
        .onboard({ partyHint: "treasury", create: true }),
    ).resolves.toMatchObject({ partyId: expect.any(String) as string });
    expect(s.api.wallets).toHaveLength(1);
  });

  it("refuses an owner that is not listed, before anything is signed", async () => {
    const s = await setup();
    const { partyId } = await s.server
      .serverWallet(spec())
      .onboard({ partyHint: "treasury", create: true });
    const signed = s.rawSigns().length;
    const unlisted = await rotated(s, false);
    const stranger = await generateP256KeyPair();
    const otherListed = await s.deploy(
      privyServerWallets(s.client, {
        authorizationKey: unlisted.next.privateKey,
        previousAuthorizationKeys: [stranger.privateKey],
      }),
    );
    for (const server of [unlisted.server, otherListed]) {
      await expect(
        server.serverWallet(spec()).provider({ partyId }),
      ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
    }
    expect(s.rawSigns()).toHaveLength(signed);
  });

  it("creates new wallets owned by the current key", async () => {
    const s = await setup();
    const { next, server, previousKeys } = await rotated(s);
    await server
      .serverWallet(spec("devnet/new"))
      .onboard({ partyHint: "new", create: true });
    const [created] = s.api.calls("POST", /^\/v1\/wallets$/u);
    expect(created?.body).toMatchObject({
      owner: { public_key: next.publicKey },
    });
    expect(previousKeys).not.toHaveBeenCalled();
  });

  it("refuses when an adapter's previous keys cannot be read, or are malformed", async () => {
    const s = await setup();
    const { partyId } = await s.server
      .serverWallet(spec())
      .onboard({ partyHint: "treasury", create: true });
    const { privy } = await rotated(s);
    for (const previousAuthorizationKeys of [
      async () => {
        throw new Error("kms handle secret-1");
      },
      async () => "nope" as never,
      async () => [{ keyRef: "old", publicKeyDer: "AAAA" }],
    ]) {
      const server = await s.deploy({ ...privy, previousAuthorizationKeys });
      const error = await server
        .serverWallet(spec())
        .provider({ partyId })
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
      expect(String(error)).not.toContain("secret-1");
    }
  });

  it("never uses a previous key for a delegated wallet", async () => {
    const d = await delegatedSetup();
    const { partyId } = await d.server
      .serverWallet(d.spec)
      .onboard({ partyHint: "ada" });
    const { next, server, previousKeys } = await rotated(d);
    const delegated = server.serverWallet(d.spec);
    // The signer quorum still holds the previous key only: Privy refuses the current key's signature.
    await expect(pay(delegated, partyId, "cmd-1")).rejects.toMatchObject({
      data: { submitted: false },
    });
    const quorum = d.api.quorums.get(d.quorum.keyQuorumId);
    if (!quorum) throw new Error("no quorum");
    d.api.quorums.set(quorum.id, {
      ...quorum,
      authorization_keys: [
        ...quorum.authorization_keys,
        { public_key: next.publicKey, display_name: null },
      ],
    });
    await expect(pay(delegated, partyId, "cmd-2")).resolves.toMatchObject({
      tx: { status: "executed" },
    });
    expect(previousKeys).not.toHaveBeenCalled();
  });

  it("never counts a previous key as an organization's member", async () => {
    const s = await setup();
    const { next, privy, previousKeys } = await rotated(s);
    for (const [name, publicKeyDer, isMember] of [
      ["previous", s.appKey.publicKeyDer, false],
      ["current", next.publicKey, true],
    ] as const) {
      const quorum = await createPrivyKeyQuorum({
        client: s.client,
        userIds: ["did:privy:alice"],
        includeAppKey: { publicKeyDer },
        threshold: 1,
        displayName: name,
      });
      const resolved = await resolveManagedWallet(
        validateManagedSpec({
          kind: "server",
          resourceKey: `devnet/${name}`,
          displayName: name,
          privy,
          policy: allowPolicy(),
          keyQuorum: {
            keyQuorumId: quorum.keyQuorumId,
            threshold: 1,
            userIds: ["did:privy:alice"],
            authorizationPublicKeysDer: [publicKeyDer],
          },
        }),
        { allowCreate: true },
      );
      expect(resolved).toMatchObject({
        authorizationKeyRef: "app",
        appKeyIsQuorumMember: isMember,
      });
    }
    expect(previousKeys).not.toHaveBeenCalled();
  });
});
