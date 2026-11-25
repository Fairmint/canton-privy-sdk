/**
 * The ready-made Privy adapter (`/privy-node`) against a fake Privy HTTP API: a real `PrivyClient` from
 * `@privy-io/node` whose `fetch` is the fake, so the requests, the authorization signatures and Privy's own error
 * handling are the real ones. The adapter itself is not mocked.
 */
import { createPublicKey, verify } from "node:crypto";

import {
  PrivyClient,
  formatRequestForAuthorizationSignature,
  generateP256KeyPair,
  type KeyQuorum,
  type Wallet,
} from "@privy-io/node";
import { describe, expect, it } from "vitest";

import {
  CantonPrivyError,
  deriveCantonPrivyStableId,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Command,
} from "../src/index.js";
import {
  createPrivyNodeManagedWalletAdapter,
  privyNodeAuthorizationKey,
  type PrivyNodeClient,
} from "../src/privy-node.js";
import {
  createCantonPrivyCip103Provider,
  onboardCantonPrivyParty,
  proposeCantonPrivyOrganizationTransaction,
  type CantonPrivyCip103ErrorEvent,
  type CantonPrivyManagedWallet,
  type PrivyManagedWalletAdapter,
} from "../src/server.js";
import {
  AUDIENCE,
  allowAllPolicy,
  createEd25519Key,
  createTestBackend,
  fromHex,
  managedWallet,
  toHex,
  type TestAuth,
  type TestKey,
} from "./support.js";

const APP_ID = "test-app";
const APP_SECRET = "privy-app-secret-0123456789abcdef-never-logged";
const API_URL = "https://privy.test";
const BASIC = `Basic ${btoa(`${APP_ID}:${APP_SECRET}`)}`;
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";

function mintOfferCommand(): CantonPrivyCip103Command {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId: "00d1",
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly path: string;
  readonly search: URLSearchParams;
  readonly headers: Headers;
  readonly body: Record<string, unknown> | undefined;
}

type Override = (request: RecordedRequest) => Response | undefined;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

/**
 * Privy's wallet API in memory. Wallets are created for `key` (the Ed25519 key Privy would generate), owned by a new
 * key quorum of the requested owner key; raw signing checks the request's authorization signature against the owner.
 */
function createFakePrivyApi(key: TestKey) {
  const requests: RecordedRequest[] = [];
  const wallets: Wallet[] = [];
  const quorums = new Map<string, KeyQuorum>();
  const byIdempotencyKey = new Map<string, Wallet>();
  const state: { override?: Override; signWith: TestKey } = { signWith: key };
  let ids = 0;

  const fetch = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = String(input instanceof Request ? input.url : input);
    const parsed = new URL(url);
    const headers = new Headers(init?.headers as HeadersInit | undefined);
    const body =
      typeof init?.body === "string"
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : undefined;
    const request: RecordedRequest = {
      method: init?.method ?? "GET",
      url,
      path: parsed.pathname,
      search: parsed.searchParams,
      headers,
      body,
    };
    requests.push(request);
    if (
      headers.get("authorization") !== BASIC ||
      headers.get("privy-app-id") !== APP_ID
    ) {
      return json(401, { error: "Invalid app credentials" });
    }
    const overridden = state.override?.(request);
    if (overridden) return overridden;

    if (request.method === "GET" && request.path === "/v1/wallets") {
      const externalId = request.search.get("external_id");
      // Privy's default: archived wallets are hidden unless include_archived=true.
      const includeArchived = request.search.get("include_archived") === "true";
      return json(200, {
        data: wallets.filter(
          (wallet) =>
            wallet.external_id === externalId &&
            (includeArchived || wallet.archived_at == null),
        ),
        next_cursor: null,
      });
    }
    if (request.method === "POST" && request.path === "/v1/wallets") {
      const idempotencyKey = headers.get("privy-idempotency-key") ?? "";
      const existing = byIdempotencyKey.get(idempotencyKey);
      if (existing) return json(200, existing);
      const owner = body?.owner as { public_key?: unknown } | undefined;
      if (
        body?.chain_type !== "canton" ||
        typeof owner?.public_key !== "string" ||
        !Array.isArray(body.policy_ids) ||
        typeof body.external_id !== "string" ||
        !idempotencyKey
      ) {
        return json(400, { error: "Invalid wallet request" });
      }
      ids += 1;
      const quorum: KeyQuorum = {
        id: `quorum-${ids}`,
        authorization_keys: [
          { public_key: owner.public_key, display_name: null },
        ],
        authorization_threshold: 1,
        display_name: null,
        user_ids: null,
      };
      quorums.set(quorum.id, quorum);
      const wallet: Wallet = {
        id: `wallet-${ids}`,
        address: key.address,
        chain_type: "canton",
        created_at: 1_700_000_000_000,
        exported_at: null,
        imported_at: null,
        owner_id: quorum.id,
        policy_ids: body.policy_ids as string[],
        additional_signers: [],
        external_id: body.external_id,
        public_key: key.privyPublicKey,
        ...(typeof body.display_name === "string"
          ? { display_name: body.display_name }
          : {}),
      };
      wallets.push(wallet);
      byIdempotencyKey.set(idempotencyKey, wallet);
      return json(200, wallet);
    }
    const quorumMatch = /^\/v1\/key_quorums\/([^/]+)$/u.exec(request.path);
    if (request.method === "GET" && quorumMatch) {
      const quorum = quorums.get(decodeURIComponent(quorumMatch[1] ?? ""));
      return quorum ? json(200, quorum) : json(404, { error: "Not found" });
    }
    const signMatch = /^\/v1\/wallets\/([^/]+)\/raw_sign$/u.exec(request.path);
    if (request.method === "POST" && signMatch) {
      const wallet = wallets.find(
        (candidate) => candidate.id === decodeURIComponent(signMatch[1] ?? ""),
      );
      if (!wallet) return json(404, { error: "Not found" });
      const quorum = quorums.get(wallet.owner_id ?? "");
      const signature = headers.get("privy-authorization-signature") ?? "";
      const payload = formatRequestForAuthorizationSignature({
        version: 1,
        method: "POST",
        url,
        body,
        headers: {
          "privy-app-id": APP_ID,
          ...(headers.get("privy-idempotency-key")
            ? {
                "privy-idempotency-key": headers.get("privy-idempotency-key")!,
              }
            : {}),
          ...(headers.get("privy-request-expiry")
            ? { "privy-request-expiry": headers.get("privy-request-expiry")! }
            : {}),
        },
      });
      const authorized = (quorum?.authorization_keys ?? []).some(
        ({ public_key }) =>
          signature !== "" &&
          verify(
            "sha256",
            payload,
            createPublicKey({
              key: Buffer.from(public_key, "base64"),
              format: "der",
              type: "spki",
            }),
            Buffer.from(signature, "base64"),
          ),
      );
      if (!authorized) return json(401, { error: "Invalid signature" });
      const hash = (body?.params as { hash?: string } | undefined)?.hash ?? "";
      const signed = await state.signWith.sign(fromHex(hash.slice(2)));
      return json(200, {
        method: "raw_sign",
        data: { encoding: "hex", signature: `0x${toHex(signed)}` },
      });
    }
    return json(404, { error: "Not found" });
  };

  return {
    fetch,
    requests,
    wallets,
    quorums,
    state,
    calls: (method: string, pattern: RegExp) =>
      requests.filter(
        (request) => request.method === method && pattern.test(request.path),
      ),
  };
}

type FakePrivyApi = ReturnType<typeof createFakePrivyApi>;

const managedAuth = (account: CantonPrivyCip103Account): TestAuth => ({
  type: "managed",
  publicKeyBase64: account.publicKeyBase64,
});

async function setup(
  options: {
    readonly onError?: (event: CantonPrivyCip103ErrorEvent) => void;
    readonly wallet?: Partial<CantonPrivyManagedWallet>;
    readonly authorizationContext?: Parameters<
      typeof createPrivyNodeManagedWalletAdapter
    >[0]["authorizationContext"];
  } = {},
) {
  const key = await createEd25519Key("treasury");
  const authorization = await generateP256KeyPair();
  const api = createFakePrivyApi(key);
  const client = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  });
  const authorizationKey = await privyNodeAuthorizationKey({
    keyRef: "stage",
    privateKey: authorization.privateKey,
  });
  const privy = createPrivyNodeManagedWalletAdapter({
    client,
    authorizationContext:
      options.authorizationContext ??
      ((keyRef) =>
        keyRef === "stage"
          ? { authorization_private_keys: [authorization.privateKey] }
          : undefined),
  });
  const { backend, ledger, partyLedger } = await createTestBackend(
    options.onError ? { onError: options.onError } : {},
  );
  const wallet = managedWallet(authorizationKey, privy, {
    resourceKey: "devnet/treasury",
    displayName: "Treasury",
    policy: allowAllPolicy(),
    ...options.wallet,
  });
  const onboard = (allowCreate = true) =>
    onboardCantonPrivyParty({
      wallet,
      allowCreate,
      audience: AUDIENCE,
      backend,
      auth: managedAuth,
      partyHint: "treasury",
    });
  const provider = () =>
    createCantonPrivyCip103Provider({
      wallet,
      audience: AUDIENCE,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend,
      auth: managedAuth,
    });
  const externalId = deriveCantonPrivyStableId("canton_privy", [
    "devnet/treasury",
  ]);
  return {
    key,
    authorization,
    authorizationKey,
    api,
    client,
    privy,
    backend,
    ledger,
    partyLedger,
    wallet,
    onboard,
    provider,
    externalId,
  };
}

/** Seeds a wallet in the fake API as Privy would hold it (owned by a fresh one-key quorum unless changed). */
function seedWallet(
  api: FakePrivyApi,
  key: TestKey,
  ownerPublicKey: string,
  overrides: Partial<Wallet> & { readonly external_id: string },
  quorum: Partial<KeyQuorum> = {},
): Wallet {
  const id = `seeded-${api.wallets.length + 1}`;
  api.quorums.set(`quorum-${id}`, {
    id: `quorum-${id}`,
    authorization_keys: [{ public_key: ownerPublicKey, display_name: null }],
    authorization_threshold: 1,
    display_name: null,
    user_ids: null,
    ...quorum,
  });
  const wallet: Wallet = {
    id,
    address: key.address,
    chain_type: "canton",
    created_at: 1_700_000_000_000,
    exported_at: null,
    imported_at: null,
    owner_id: `quorum-${id}`,
    policy_ids: ["policy-1"],
    additional_signers: [],
    public_key: key.privyPublicKey,
    ...overrides,
  };
  api.wallets.push(wallet);
  return wallet;
}

/** Every string reachable from `value` (own properties, enumerable or not, and the cause chain). */
function strings(value: unknown, seen = new Set<unknown>()): string[] {
  if (typeof value === "string") return [value];
  if (typeof value !== "object" || value === null || seen.has(value)) {
    return typeof value === "function" ? [] : [String(value)];
  }
  seen.add(value);
  const out: string[] = [];
  if (value instanceof Error) {
    out.push(String(value), value.stack ?? "");
  }
  for (const name of Object.getOwnPropertyNames(value)) {
    out.push(name, ...strings((value as Record<string, unknown>)[name], seen));
  }
  try {
    out.push(JSON.stringify(value, Object.getOwnPropertyNames(value)) ?? "");
  } catch {
    // circular: covered by the walk
  }
  return out;
}

function expectNoSecrets(error: unknown, secrets: readonly string[]) {
  const text = strings(error).join("\n");
  for (const secret of secrets) {
    expect(secret.length).toBeGreaterThan(8);
    expect(text).not.toContain(secret);
  }
}

describe("createPrivyNodeManagedWalletAdapter over a fake Privy API", () => {
  it("runs the README managed quick start: creates the wallet, onboards the party and executes", async () => {
    const s = await setup();
    const onboarded = await s.onboard();
    expect(onboarded).toMatchObject({
      partyId: s.key.partyId,
      outcome: "created",
    });

    const created = s.api.calls("POST", /^\/v1\/wallets$/u);
    expect(created).toHaveLength(1);
    expect(created[0]?.body).toEqual({
      chain_type: "canton",
      external_id: s.externalId,
      display_name: "Treasury",
      owner: { public_key: s.authorizationKey.publicKeyDerBase64 },
      policy_ids: ["policy-1"],
    });
    expect(created[0]?.headers.get("privy-idempotency-key")).toMatch(
      /^privy_wallet_/u,
    );
    expect(s.authorizationKey.publicKeyDerBase64).toBe(
      s.authorization.publicKey,
    );

    const signs = s.api.calls("POST", /\/raw_sign$/u);
    expect(signs).toHaveLength(1);
    const sign = signs[0]!;
    expect(sign.path).toBe("/v1/wallets/wallet-1/raw_sign");
    expect(sign.headers.get("privy-authorization-signature")).toBeTruthy();
    expect(sign.headers.get("privy-idempotency-key")).toMatch(
      /^privy_raw_sign_/u,
    );
    const hash = (sign.body?.params as { hash: string }).hash;
    expect(hash).toMatch(/^0x[0-9a-f]{68}$/u);
    expect(s.partyLedger.allocate).toHaveBeenCalledTimes(1);
    const expiry = Number(sign.headers.get("privy-request-expiry"));
    expect(Number.isSafeInteger(expiry)).toBe(true);
    expect(expiry).toBeGreaterThan(Date.now());

    const provider = await s.provider();
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "cmd-1" },
      }),
    ).resolves.toEqual({
      tx: {
        status: "executed",
        commandId: "cmd-1",
        payload: { updateId: "update-1", completionOffset: 42 },
      },
    });
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    const txSign = s.api.calls("POST", /\/raw_sign$/u)[1]!;
    const prepared = await s.ledger.prepareSubmission.mock.results[0]!.value;
    expect((txSign.body?.params as { hash: string }).hash).toBe(
      `0x${(prepared as { preparedTransactionHashHex: string }).preparedTransactionHashHex}`,
    );
    // Only one wallet was ever created; the provider recovered it by external ID.
    expect(s.api.calls("POST", /^\/v1\/wallets$/u)).toHaveLength(1);
  });

  it("recovers the wallet by external ID on a second onboarding, without creating one", async () => {
    const s = await setup();
    await s.onboard();
    const before = s.api.requests.length;
    await expect(s.onboard(false)).resolves.toMatchObject({
      partyId: s.key.partyId,
    });
    const later = s.api.requests.slice(before);
    expect(
      later.filter((r) => r.method === "POST" && r.path === "/v1/wallets"),
    ).toHaveLength(0);
    expect(later[0]?.path).toBe("/v1/wallets");
    expect(later[0]?.search.get("external_id")).toBe(s.externalId);
    expect(later[1]?.path).toBe("/v1/key_quorums/quorum-1");
  });

  it("finds an archived wallet and refuses it, never creating a replacement", async () => {
    const s = await setup();
    seedWallet(s.api, s.key, s.authorizationKey.publicKeyDerBase64, {
      external_id: s.externalId,
      archived_at: 1_700_000_000_002,
    });
    for (const allowCreate of [true, false]) {
      const error = await s
        .onboard(allowCreate)
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        phase: "wallet",
      });
    }
    await expect(s.provider()).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
    });
    // Every lookup asked for the one derived external ID, archived wallets too; nothing was created or signed.
    const lookups = s.api.calls("GET", /^\/v1\/wallets$/u);
    expect(lookups.length).toBeGreaterThan(0);
    for (const lookup of lookups) {
      expect(lookup.search.get("external_id")).toBe(s.externalId);
      expect(lookup.search.get("include_archived")).toBe("true");
    }
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
  });

  it("refuses a missing wallet without allowCreate (no create request)", async () => {
    const s = await setup();
    await expect(s.onboard(false)).rejects.toMatchObject({
      code: "MANAGED_WALLET_REQUIRES_RECOVERY",
    });
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
  });

  for (const [name, wallet, quorum] of [
    ["a two-key owner quorum", {}, { twoKeys: true }],
    ["a 2-of-n threshold", {}, { authorization_threshold: 2 }],
    ["an owner quorum with users", {}, { user_ids: ["did:privy:user"] }],
    ["a nested owner quorum", {}, { key_quorum_ids: ["quorum-x"] }],
    ["no owner", { owner_id: null }, {}],
    [
      "an additional signer",
      { additional_signers: [{ signer_id: "quorum-y" }] },
      {},
    ],
    ["an exported key", { exported_at: 1_700_000_000_001 }, {}],
    ["an imported key", { imported_at: 1_700_000_000_001 }, {}],
  ] as const) {
    it(`refuses ${name} as WALLET_OWNERSHIP_MISMATCH before any signing`, async () => {
      const s = await setup();
      const { twoKeys, ...quorumOverrides } = {
        twoKeys: false,
        ...quorum,
      } as { twoKeys: boolean } & Partial<KeyQuorum>;
      const extra = await generateP256KeyPair();
      seedWallet(
        s.api,
        s.key,
        s.authorizationKey.publicKeyDerBase64,
        { external_id: s.externalId, ...wallet } as Partial<Wallet> & {
          external_id: string;
        },
        {
          ...quorumOverrides,
          ...(twoKeys
            ? {
                authorization_keys: [
                  {
                    public_key: s.authorizationKey.publicKeyDerBase64,
                    display_name: null,
                  },
                  { public_key: extra.publicKey, display_name: null },
                ],
              }
            : {}),
        },
      );
      await expect(s.onboard()).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
      });
      await expect(s.provider()).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
      });
      expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
    });
  }

  for (const [name, additionalSigners] of [
    ["without additional_signers", undefined],
    ["whose additional_signers is not an array", {}],
  ] as const) {
    it(`refuses a wallet ${name} as PRIVY_INVALID_RESPONSE before any signing`, async () => {
      const s = await setup();
      seedWallet(s.api, s.key, s.authorizationKey.publicKeyDerBase64, {
        external_id: s.externalId,
        additional_signers: additionalSigners,
      } as unknown as Partial<Wallet> & { external_id: string });
      await expect(s.onboard()).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
        message: "Privy returned invalid managed-wallet metadata.",
      });
      await expect(s.provider()).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
      });
      expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
    });
  }

  it("leaves the owner key, policy set and address to the core's exact checks", async () => {
    const other = await generateP256KeyPair();
    const otherKey = await createEd25519Key("other");
    for (const [overrides, owner, code] of [
      [{}, other.publicKey, "WALLET_OWNERSHIP_MISMATCH"],
      [{ policy_ids: ["policy-2"] }, undefined, "WALLET_POLICY_MISMATCH"],
      [{ address: otherKey.address }, undefined, "WALLET_PUBLIC_KEY_MISMATCH"],
    ] as const) {
      const s = await setup();
      seedWallet(s.api, s.key, owner ?? s.authorizationKey.publicKeyDerBase64, {
        external_id: s.externalId,
        ...(overrides as Partial<Wallet>),
      });
      await expect(s.onboard()).rejects.toMatchObject({ code });
      expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
    }
  });

  it("refuses a Solana or Stellar wallet from Privy before any signing", async () => {
    for (const chain_type of ["solana", "stellar"] as const) {
      const s = await setup();
      seedWallet(s.api, s.key, s.authorizationKey.publicKeyDerBase64, {
        external_id: s.externalId,
        chain_type,
      } as Partial<Wallet> & { external_id: string });
      for (const attempt of [() => s.onboard(), () => s.provider()]) {
        await expect(attempt(), chain_type).rejects.toMatchObject({
          code: "PRIVY_INVALID_RESPONSE",
          phase: "wallet",
          message: "The managed Privy wallet is not a canton wallet.",
        });
      }
      // No wallet creation and no raw signing.
      expect(s.api.calls("POST", /.*/u), chain_type).toHaveLength(0);
    }
  });

  it("does not implement organization wallets: a quorum-owned wallet, a quorum raw sign and the intent methods are refused before any request", async () => {
    const s = await setup();
    // A 2-of-2 quorum of the app's key and a user: an organization wallet.
    seedWallet(
      s.api,
      s.key,
      s.authorizationKey.publicKeyDerBase64,
      { external_id: s.externalId },
      { authorization_threshold: 2, user_ids: ["did:privy:alice"] },
    );
    const keyQuorum = {
      keyQuorumId: "quorum-seeded-1",
      threshold: 2,
      userIds: ["did:privy:alice"],
      authorizationPublicKeysDerBase64: [s.authorizationKey.publicKeyDerBase64],
    };
    for (const attempt of [
      () => s.onboard(),
      () => s.provider(),
      () =>
        createCantonPrivyCip103Provider({
          wallet: { ...s.wallet, keyQuorum },
          audience: AUDIENCE,
          partyId: s.key.partyId,
          networkId: "canton:devnet",
          backend: s.backend,
          auth: managedAuth,
          approvals: { users: [{ userId: "did:privy:alice", jwt: "a.b.c" }] },
        }),
    ]) {
      await expect(attempt()).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
      });
    }
    // The organization functions need the intent methods, which this adapter does not offer.
    expect(s.privy.createKeyQuorumWallet).toBeUndefined();
    expect(s.privy.createRawSignIntent).toBeUndefined();
    expect(s.privy.getIntent).toBeUndefined();
    expect(s.privy.authorizeIntent).toBeUndefined();
    expect(s.privy.rejectIntent).toBeUndefined();
    await expect(
      proposeCantonPrivyOrganizationTransaction({
        wallet: { ...s.wallet, keyQuorum },
        audience: AUDIENCE,
        partyId: s.key.partyId,
        backend: s.backend,
        auth: managedAuth,
        ttlMs: 60 * 60_000,
        command: {
          ExerciseCommand: {
            templateId: "#pkg:Module:Template",
            contractId: "00c1",
            choice: "Choice",
            choiceArgument: {},
          },
        },
      }),
    ).rejects.toThrowError(/createRawSignIntent/u);
    // A raw sign carrying a quorum is refused unsent: this adapter signs with the one authorization key only.
    await expect(
      s.privy.rawSign({
        walletId: "seeded-1",
        authorizationKeyRef: "stage",
        payloadHex: "ab".repeat(32),
        idempotencyKey: "idem-1",
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        quorum: { authorizationKeyRefs: ["stage"], userJwts: ["a.b.c"] },
      }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
  });

  it("refuses a wallet without a canton public key as PRIVY_INVALID_RESPONSE", async () => {
    const s = await setup();
    const wallet = seedWallet(
      s.api,
      s.key,
      s.authorizationKey.publicKeyDerBase64,
      { external_id: s.externalId },
    );
    delete wallet.public_key;
    await expect(s.onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
    });
  });

  it("refuses two wallets for one external ID", async () => {
    const s = await setup();
    for (let i = 0; i < 2; i += 1) {
      seedWallet(s.api, s.key, s.authorizationKey.publicKeyDerBase64, {
        external_id: s.externalId,
      });
    }
    await expect(s.onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
    });
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
  });

  it("refuses an unknown authorization key reference with no raw-sign request", async () => {
    for (const authorizationContext of [
      () => undefined,
      () => ({}),
      () => ({ authorization_private_keys: [] }),
      () => {
        throw new Error("kms down: secret-handle-0123456789");
      },
      async () =>
        Promise.reject(new Error("kms down: secret-handle-0123456789")),
    ]) {
      const s = await setup({ authorizationContext });
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        phase: "authorization-key",
      });
      expect((error as CantonPrivyError).message).not.toContain("stage");
      expectNoSecrets(error, ["secret-handle-0123456789"]);
      expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
    }
  });

  it("reports a failing sign_fns (KMS) signer as AUTHORIZATION_KEY_UNAVAILABLE, retryable, before any raw-sign request", async () => {
    for (const fail of [
      async () => {
        throw new Error("kms throttled: secret-handle-0123456789");
      },
      () => {
        throw new Error("kms down: secret-handle-0123456789");
      },
    ]) {
      const s = await setup({
        authorizationContext: () => ({ sign_fns: [fail as never] }),
      });
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        phase: "authorization-key",
        retryable: true,
      });
      expect((error as CantonPrivyError).cause).toBeUndefined();
      expectNoSecrets(error, ["secret-handle-0123456789", APP_SECRET]);
      expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
    }
  });

  it("raw-signs under the key reference it validated, even if the app's config object changes afterwards", async () => {
    for (const changed of [undefined, "other-key\nref"]) {
      const s = await setup();
      const seen: string[] = [];
      const config = { ...s.authorizationKey } as { keyRef: unknown };
      const privy: PrivyManagedWalletAdapter = {
        ...s.privy,
        async findWalletByExternalId(input) {
          const found = await s.privy.findWalletByExternalId(input);
          config.keyRef = changed; // the app's object changes while the lookup is awaited
          return found;
        },
        async createWallet(input) {
          const created = await s.privy.createWallet(input);
          config.keyRef = changed;
          return created;
        },
        async rawSign(input) {
          seen.push(input.authorizationKeyRef);
          return s.privy.rawSign(input);
        },
      };
      config.keyRef = " stage ";
      await expect(
        onboardCantonPrivyParty({
          wallet: managedWallet(config as never, privy, {
            resourceKey: "devnet/treasury",
            displayName: "Treasury",
          }),
          allowCreate: true,
          audience: AUDIENCE,
          backend: s.backend,
          auth: managedAuth,
          partyHint: "treasury",
        }),
      ).resolves.toMatchObject({ partyId: s.key.partyId });
      expect(seen).toEqual(["stage"]);
    }
  });

  it("refuses a wallet with no authorization key before any Privy request", async () => {
    for (const authorizationKey of [
      undefined,
      { keyRef: "stage" },
      { keyRef: " ", publicKeyDerBase64: "" },
    ]) {
      const s = await setup({
        wallet: { authorizationKey: authorizationKey as never },
      });
      for (const run of [() => s.onboard(), () => s.provider()]) {
        const error = await run().catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(CantonPrivyError);
        expect(error).toMatchObject({
          code: "AUTHORIZATION_KEY_UNAVAILABLE",
          phase: "authorization-key",
        });
        expectNoSecrets(error, [APP_SECRET, s.authorization.privateKey]);
      }
      expect(s.api.requests).toHaveLength(0);
    }
  });

  it("refuses a signature from another key before execute", async () => {
    const s = await setup();
    await s.onboard();
    s.api.state.signWith = await createEd25519Key("intruder");
    const provider = await s.provider();
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "cmd-2" },
      }),
    ).rejects.toMatchObject({ code: -32000 });
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(2);
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses a raw-sign response that is not hex", async () => {
    const s = await setup();
    s.api.state.override = (request) =>
      request.path.endsWith("/raw_sign")
        ? json(200, {
            method: "raw_sign",
            data: { encoding: "base64", signature: "AAAA" },
          })
        : undefined;
    await expect(s.onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      phase: "raw-sign",
    });
  });

  describe("never surfaces secrets from a Privy failure", () => {
    for (const [status, retryable] of [
      [400, false],
      [401, false],
      [404, false],
      [429, true],
      [500, true],
      [503, true],
    ] as const) {
      for (const route of ["list", "create", "quorum", "raw_sign"] as const) {
        it(`${status} on ${route}`, async () => {
          const s = await setup();
          if (route === "quorum" || route === "raw_sign") await s.onboard();
          const matches = (request: RecordedRequest) =>
            route === "list"
              ? request.method === "GET" && request.path === "/v1/wallets"
              : route === "create"
                ? request.method === "POST" && request.path === "/v1/wallets"
                : route === "quorum"
                  ? request.path.startsWith("/v1/key_quorums/")
                  : request.path.endsWith("/raw_sign");
          const echoed: string[] = [];
          s.api.state.override = (request) => {
            if (!matches(request)) return undefined;
            // A hostile body: everything the request carried, echoed back.
            const echo = [
              APP_SECRET,
              BASIC,
              s.authorization.privateKey,
              request.headers.get("authorization") ?? "",
              request.headers.get("privy-authorization-signature") ?? "",
            ];
            echoed.push(...echo.filter(Boolean));
            return json(status, { error: echo.join(" "), message: echo });
          };
          const run = () =>
            route === "create" || route === "list"
              ? s.onboard()
              : route === "quorum"
                ? s.onboard(false)
                : s.provider().then((provider) =>
                    provider.request({
                      method: "prepareExecuteAndWait",
                      params: {
                        commands: [mintOfferCommand()],
                        commandId: "cmd-3",
                      },
                    }),
                  );
          const error = await run().catch((caught: unknown) => caught);
          expect(error).toBeInstanceOf(Error);
          if (route !== "raw_sign") {
            expect(error).toBeInstanceOf(CantonPrivyError);
            expect(error).toMatchObject({
              code: "PRIVY_UNAVAILABLE",
              phase: "wallet",
              retryable,
              safeContext: { privyStatus: status },
            });
            expect((error as CantonPrivyError).cause).toBeUndefined();
          } else {
            expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
          }
          expect(echoed.length).toBeGreaterThan(0);
          expectNoSecrets(error, [
            APP_SECRET,
            btoa(`${APP_ID}:${APP_SECRET}`),
            s.authorization.privateKey,
            ...echoed.filter((value) => value.length > 8),
          ]);
        });
      }
    }

    it("raw signing failure: PRIVY_UNAVAILABLE with only the status, through onboarding", async () => {
      const s = await setup();
      s.api.state.override = (request) =>
        request.path.endsWith("/raw_sign")
          ? json(500, { error: `${APP_SECRET} ${s.authorization.privateKey}` })
          : undefined;
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "PRIVY_UNAVAILABLE",
        phase: "raw-sign",
        retryable: true,
        safeContext: { privyStatus: 500 },
        message: "Privy raw signing failed.",
      });
      expect((error as CantonPrivyError).cause).toBeUndefined();
      expectNoSecrets(error, [APP_SECRET, s.authorization.privateKey]);
    });

    it("a network failure is retryable and carries no secret", async () => {
      const s = await setup();
      const fetchFailure = new TypeError(`fetch failed: ${APP_SECRET}`);
      const client = new PrivyClient({
        appId: APP_ID,
        appSecret: APP_SECRET,
        apiUrl: API_URL,
        fetch: async () => {
          throw fetchFailure;
        },
        maxRetries: 0,
        logLevel: "off",
      });
      const privy = createPrivyNodeManagedWalletAdapter({
        client,
        authorizationContext: () => ({
          authorization_private_keys: [s.authorization.privateKey],
        }),
      });
      const error = await onboardCantonPrivyParty({
        wallet: managedWallet(s.authorizationKey, privy),
        allowCreate: true,
        audience: AUDIENCE,
        backend: s.backend,
        auth: managedAuth,
        partyHint: "treasury",
      }).catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "PRIVY_UNAVAILABLE",
        retryable: true,
        safeContext: {},
      });
      expectNoSecrets(error, [APP_SECRET]);
    });

    it("a local error from Privy's client (a malformed private key) is not retryable and not echoed", async () => {
      const s = await setup({
        authorizationContext: () => ({
          authorization_private_keys: ["not-a-key-but-secret-0123456789"],
        }),
      });
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "PRIVY_UNAVAILABLE",
        phase: "raw-sign",
        retryable: false,
      });
      expectNoSecrets(error, ["not-a-key-but-secret-0123456789"]);
      expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
    });

    it("the backend's onError and the provider's error data carry no secret", async () => {
      const events: CantonPrivyCip103ErrorEvent[] = [];
      const s = await setup({ onError: (event) => events.push(event) });
      await s.onboard();
      s.api.state.override = (request) =>
        request.path.endsWith("/raw_sign")
          ? json(401, {
              error: `${APP_SECRET} ${BASIC} ${s.authorization.privateKey}`,
            })
          : undefined;
      const provider = await s.provider();
      const error = await provider
        .request({
          method: "prepareExecuteAndWait",
          params: { commands: [mintOfferCommand()], commandId: "cmd-4" },
        })
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(Error);
      for (const value of [error, events]) {
        expectNoSecrets(value, [
          APP_SECRET,
          btoa(`${APP_ID}:${APP_SECRET}`),
          s.authorization.privateKey,
        ]);
      }
      expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    });
  });
});

describe("privyNodeAuthorizationKey", () => {
  it("derives Privy's public key from the private key", async () => {
    const pair = await generateP256KeyPair();
    await expect(
      privyNodeAuthorizationKey({ keyRef: "k", privateKey: pair.privateKey }),
    ).resolves.toEqual({ keyRef: "k", publicKeyDerBase64: pair.publicKey });
  });

  it("accepts the wallet-auth: prefix and line-wrapped input", async () => {
    const pair = await generateP256KeyPair();
    const wrapped = `wallet-auth:${pair.privateKey.replace(/(.{20})/gu, "$1\n")}\n`;
    await expect(
      privyNodeAuthorizationKey({ keyRef: " k ", privateKey: wrapped }),
    ).resolves.toEqual({ keyRef: "k", publicKeyDerBase64: pair.publicKey });
  });

  it("refuses anything else without echoing it", async () => {
    const pair = await generateP256KeyPair();
    const ed25519 = (await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const ed25519Pkcs8 = Buffer.from(
      await crypto.subtle.exportKey("pkcs8", ed25519.privateKey),
    ).toString("base64");
    for (const privateKey of [
      "not base64 at all: secret-material-0123456789",
      pair.publicKey, // an SPKI, not a PKCS#8 key
      ed25519Pkcs8,
      `${pair.privateKey.slice(0, 40)}secret-material-0123456789`,
      `wallet-api:${pair.privateKey}`, // only Privy's wallet-auth: prefix is read
      undefined as unknown as string,
    ]) {
      const error = await privyNodeAuthorizationKey({
        keyRef: "k",
        privateKey,
      }).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        phase: "authorization-key",
        safeContext: {},
      });
      expect((error as CantonPrivyError).cause).toBeUndefined();
      if (typeof privateKey === "string") {
        expectNoSecrets(error, [
          privateKey,
          pair.privateKey,
          "secret-material-0123456789",
        ]);
      }
    }
    await expect(
      privyNodeAuthorizationKey({ keyRef: " ", privateKey: pair.privateKey }),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
  });
});

describe("createPrivyNodeManagedWalletAdapter options", () => {
  it("refuses a missing client or authorizationContext", () => {
    const client = new PrivyClient({ appId: APP_ID, appSecret: APP_SECRET });
    for (const options of [
      undefined,
      {},
      { client: {}, authorizationContext: () => undefined },
      {
        client: { wallets: () => ({}) },
        authorizationContext: () => undefined,
      },
      { client },
      { client, authorizationContext: "stage" },
    ]) {
      expect(() =>
        createPrivyNodeManagedWalletAdapter(options as never),
      ).toThrowError(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }),
      );
    }
  });

  it("types: a PrivyClient is a PrivyNodeClient, and the adapter is a PrivyManagedWalletAdapter", () => {
    const client: PrivyNodeClient = new PrivyClient({
      appId: APP_ID,
      appSecret: APP_SECRET,
    });
    const adapter: PrivyManagedWalletAdapter =
      createPrivyNodeManagedWalletAdapter({
        client,
        authorizationContext: () => undefined,
      });
    expect(typeof adapter.rawSign).toBe("function");
  });
});
