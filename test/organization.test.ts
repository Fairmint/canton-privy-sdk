/**
 * Organization wallets: a Privy `canton` wallet owned by a key quorum. Privy is a fake here (no live credentials): it
 * counts quorum approvals exactly as its API does for `rawSign` with an authorization context, and runs raw-sign
 * intents through pending, executed (with the wallet's signature), rejected and expired.
 */
import { describe, expect, it, vi } from "vitest";

import {
  CantonPrivyCip103Error,
  CantonPrivyError,
  deriveCantonPrivyStableId,
  type CantonPrivyCip103Command,
} from "../src/index.js";
import {
  CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS,
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  allowCantonPrivyCip103Choices,
  approveCantonPrivyOrganizationTransaction,
  createCantonPrivyCip103Backend,
  createCantonPrivyCip103Provider,
  createInMemoryCantonPrivyReplayStore,
  onboardCantonPrivyParty,
  proposeCantonPrivyOrganizationTransaction,
  rejectCantonPrivyOrganizationTransaction,
  resumeCantonPrivyOrganizationTransaction,
  type CantonPrivyManagedWallet,
  type CantonPrivyOrganizationActorInput,
  type CantonPrivyOrganizationTicket,
  type CantonPrivyReplayStore,
  type PrivyKeyQuorumOwner,
  type PrivyManagedWalletAdapter,
  type PrivyManagedWalletRecord,
  type PrivyRawSignIntentRecord,
} from "../src/server.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  allowAllPolicy,
  createAuthorizationKey,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  type TestKey,
} from "./support.js";

const NOW = Date.parse("2026-11-24T12:00:00.000Z");
const HOUR = 60 * 60_000;
const ALICE = "did:privy:alice";
const BOB = "did:privy:bob";
const CAROL = "did:privy:carol";
const MALLORY = "did:privy:mallory";
const JWTS: Readonly<Record<string, string>> = {
  [ALICE]: "jwt.alice.signature",
  [BOB]: "jwt.bob.signature",
  [CAROL]: "jwt.carol.signature",
  [MALLORY]: "jwt.mallory.signature",
};
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const TRANSFER_FACTORY =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory";

function mintOfferCommand(contractId = "00d1"): CantonPrivyCip103Command {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId,
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

type Auth = { readonly userId: string };

/**
 * Privy's organization wallet API in memory. The wallet is owned by `quorum`; `rawSign` signs only when its
 * authorization context meets the threshold with members, and intents execute once enough members authorized them.
 */
function createFakePrivyOrganization(input: {
  readonly key: TestKey;
  readonly appKey: {
    readonly keyRef: string;
    readonly publicKeyDerBase64: string;
  };
  readonly quorum: PrivyKeyQuorumOwner;
  readonly clock: () => number;
}) {
  const { key, appKey, clock } = input;
  let quorum: PrivyKeyQuorumOwner & { nestedKeyQuorumIds?: readonly string[] } =
    input.quorum;
  let additionalSignerIds: readonly string[] = [];
  /** Signs with this key instead of the wallet's (a compromised or confused Privy). */
  let signingKey: TestKey = key;
  const memberCount = (approvers: {
    readonly keyRefs: readonly string[];
    readonly jwts: readonly string[];
  }): number => {
    const keyMember = quorum.authorizationPublicKeysDerBase64.includes(
      appKey.publicKeyDerBase64,
    );
    const users = new Set(
      approvers.jwts
        .map((jwt) => Object.keys(JWTS).find((id) => JWTS[id] === jwt))
        .filter((id): id is string => id !== undefined)
        .filter((id) => quorum.userIds.includes(id)),
    );
    const keys = approvers.keyRefs.filter(
      (ref) => ref === appKey.keyRef && keyMember,
    ).length;
    return users.size + keys;
  };
  const record = (externalId: string): PrivyManagedWalletRecord => ({
    walletId: "org-wallet",
    externalId,
    address: key.address,
    publicKeyBase64: key.publicKeyBase64,
    ownerKeyQuorum: { ...quorum },
    additionalSignerIds: [...additionalSignerIds],
    policyIds: ["policy-1"],
  });
  interface StoredIntent {
    intentId: string;
    walletId: string;
    hashHex: string;
    status: PrivyRawSignIntentRecord["status"];
    expiresAtMs: number;
    signers: Set<string>;
    signatureHex?: string;
  }
  const intents = new Map<string, StoredIntent>();
  const view = (intent: StoredIntent): PrivyRawSignIntentRecord => {
    if (intent.status === "pending" && clock() >= intent.expiresAtMs) {
      intent.status = "expired";
    }
    return {
      intentId: intent.intentId,
      intentType: "RAW_SIGN",
      walletId: intent.walletId,
      hashHex: intent.hashHex,
      status: intent.status,
      expiresAtMs: intent.expiresAtMs,
      ...(intent.signatureHex !== undefined
        ? { signatureHex: intent.signatureHex }
        : {}),
      approvals: [
        { threshold: quorum.threshold, approved: intent.signers.size },
      ],
    };
  };
  const find = (intentId: string): StoredIntent => {
    const intent = intents.get(intentId);
    if (!intent) throw new Error("404 intent not found");
    return intent;
  };
  const adapter = {
    findWalletByExternalId: vi.fn<
      PrivyManagedWalletAdapter["findWalletByExternalId"]
    >(async ({ externalId }) => record(externalId)),
    createWallet: vi.fn<PrivyManagedWalletAdapter["createWallet"]>(async () => {
      throw new Error("not a single-key wallet");
    }),
    /** Creates the wallet as Privy would: owned by the named quorum, with exactly the signers and policies asked for. */
    createKeyQuorumWallet: vi.fn<
      NonNullable<PrivyManagedWalletAdapter["createKeyQuorumWallet"]>
    >(async (input) => ({
      walletId: "org-wallet",
      externalId: input.externalId,
      address: key.address,
      publicKeyBase64: key.publicKeyBase64,
      ownerKeyQuorum: { ...quorum, keyQuorumId: input.ownerKeyQuorumId },
      additionalSignerIds: [...input.additionalSignerIds],
      policyIds: [...input.policyIds],
    })),
    rawSign: vi.fn<PrivyManagedWalletAdapter["rawSign"]>(async (request) => {
      if (
        !request.quorum ||
        memberCount({
          keyRefs: request.quorum.authorizationKeyRefs,
          jwts: request.quorum.userJwts,
        }) < quorum.threshold
      ) {
        throw new Error("401 insufficient authorization signatures");
      }
      return {
        signatureHex: `0x${await signingKey.signHex(request.payloadHex)}`,
      };
    }),
    createRawSignIntent: vi.fn<
      NonNullable<PrivyManagedWalletAdapter["createRawSignIntent"]>
    >(async (request) => {
      const intentId = `intent-${String(intents.size + 1)}`;
      const intent: StoredIntent = {
        intentId,
        walletId: request.walletId,
        hashHex: `0x${request.payloadHex}`,
        status: "pending",
        expiresAtMs: Date.parse(request.expiresAt),
        signers: new Set(),
      };
      intents.set(intentId, intent);
      return view(intent);
    }),
    getIntent: vi.fn<NonNullable<PrivyManagedWalletAdapter["getIntent"]>>(
      async ({ intentId }) => view(find(intentId)),
    ),
    authorizeIntent: vi.fn<
      NonNullable<PrivyManagedWalletAdapter["authorizeIntent"]>
    >(async (request) => {
      const intent = find(request.intentId);
      view(intent);
      if (intent.status !== "pending") throw new Error("409 not pending");
      const signer =
        request.userJwt !== undefined
          ? Object.keys(JWTS).find((id) => JWTS[id] === request.userJwt)
          : request.authorizationKeyRef === appKey.keyRef &&
              quorum.authorizationPublicKeysDerBase64.includes(
                appKey.publicKeyDerBase64,
              )
            ? "app-key"
            : undefined;
      if (
        signer === undefined ||
        (signer !== "app-key" && !quorum.userIds.includes(signer))
      ) {
        throw new Error("401 not a member");
      }
      intent.signers.add(signer);
      if (intent.signers.size >= quorum.threshold) {
        intent.status = "executed";
        intent.signatureHex = `0x${await signingKey.signHex(intent.hashHex.slice(2))}`;
      }
      return view(intent);
    }),
    rejectIntent: vi.fn<NonNullable<PrivyManagedWalletAdapter["rejectIntent"]>>(
      async ({ intentId }) => {
        const intent = find(intentId);
        if (intent.status === "pending") intent.status = "rejected";
        return view(intent);
      },
    ),
  };
  return {
    adapter,
    intents,
    setQuorum: (next: typeof quorum) => {
      quorum = next;
    },
    setAdditionalSigners: (next: readonly string[]) => {
      additionalSignerIds = next;
    },
    setSigningKey: (next: TestKey) => {
      signingKey = next;
    },
  };
}

async function setup(
  options: {
    /** Members: the app key (default true) and these users; threshold. */
    readonly appKeyMember?: boolean;
    readonly users?: readonly string[];
    readonly threshold?: number;
    /** Who may act; defaults to the quorum's users and the "job" that resumes. */
    readonly authorizeActor?: (
      input: CantonPrivyOrganizationActorInput<Auth>,
    ) => boolean;
    readonly replayStore?: CantonPrivyReplayStore;
    readonly authorizeCommand?: () => boolean;
    readonly hashingSchemeVersion?:
      "HASHING_SCHEME_VERSION_V2" | "HASHING_SCHEME_VERSION_V3";
  } = {},
) {
  let clock = NOW;
  const now = () => clock;
  const key = await createEd25519Key("acme");
  const appKey = await createAuthorizationKey();
  const users = options.users ?? [ALICE, BOB, CAROL];
  const quorum: PrivyKeyQuorumOwner = {
    keyQuorumId: "kq-acme",
    threshold: options.threshold ?? 2,
    userIds: users,
    authorizationPublicKeysDerBase64:
      options.appKeyMember === false ? [] : [appKey.publicKeyDerBase64],
  };
  const privy = createFakePrivyOrganization({
    key,
    appKey,
    quorum,
    clock: now,
  });
  const ledger = createTestLedger({ now });
  const partyLedger = createTestPartyLedger();
  const authorizeActor = vi.fn(
    options.authorizeActor ??
      ((input: CantonPrivyOrganizationActorInput<Auth>) =>
        users.includes(input.auth.userId) || input.auth.userId === "job"),
  );
  const makeBackend = (replayStore?: CantonPrivyReplayStore) =>
    createCantonPrivyCip103Backend<Auth>({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: replayStore ?? createInMemoryCantonPrivyReplayStore(),
      now,
      ledger,
      resolveAccount: async (_auth, claimed) => claimed,
      authorizeCommand:
        options.authorizeCommand ??
        allowCantonPrivyCip103Choices(CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES),
      synchronizerId: SYNCHRONIZER,
      onboarding: { ledger: partyLedger, authorizeParty: () => true },
      organization: { authorizeActor },
      ...(options.hashingSchemeVersion !== undefined
        ? { hashingSchemeVersion: options.hashingSchemeVersion }
        : {}),
    });
  const backend = await makeBackend(options.replayStore);
  const policy = allowAllPolicy();
  const wallet: CantonPrivyManagedWallet = {
    kind: "privy-managed",
    resourceKey: "devnet/org/acme",
    displayName: "Acme treasury",
    authorizationKey: appKey,
    privy: privy.adapter,
    policy,
    keyQuorum: quorum,
  };
  const partyId = `acme::${key.fingerprint}`;
  const base = (userId: string, backendOverride = backend) => ({
    wallet,
    audience: AUDIENCE,
    partyId,
    backend: backendOverride,
    auth: { userId },
    now,
  });
  return {
    key,
    appKey,
    quorum,
    privy,
    ledger,
    partyLedger,
    backend,
    makeBackend,
    authorizeActor,
    policy,
    wallet,
    partyId,
    base,
    advance: (ms: number) => {
      clock += ms;
    },
    now,
  };
}

describe("organization wallet checks", () => {
  it("accepts the wallet only when Privy's owner quorum matches exactly", async () => {
    const env = await setup();
    const provider = () =>
      createCantonPrivyCip103Provider({
        ...env.base(ALICE),
        networkId: "canton:devnet",
        approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
      });
    await expect(provider()).resolves.toBeDefined();

    const mismatches: [
      string,
      typeof env.quorum & { nestedKeyQuorumIds?: string[] },
    ][] = [
      ["another quorum", { ...env.quorum, keyQuorumId: "kq-other" }],
      ["a lower threshold", { ...env.quorum, threshold: 1 }],
      ["a missing member", { ...env.quorum, userIds: [ALICE, BOB] }],
      [
        "an extra member",
        { ...env.quorum, userIds: [ALICE, BOB, CAROL, MALLORY] },
      ],
      ["no app key", { ...env.quorum, authorizationPublicKeysDerBase64: [] }],
      ["a nested quorum", { ...env.quorum, nestedKeyQuorumIds: ["kq-nested"] }],
    ];
    for (const [label, quorum] of mismatches) {
      env.privy.setQuorum(quorum);
      await expect(provider(), label).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        phase: "wallet",
      });
    }
    env.privy.setQuorum(env.quorum);
    env.privy.setAdditionalSigners(["kq-delegate"]);
    await expect(provider()).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message: expect.stringMatching(/additional signers/u),
    });
    await expect(
      createCantonPrivyCip103Provider({
        ...env.base(ALICE),
        wallet: { ...env.wallet, additionalSignerIds: ["kq-delegate"] },
        networkId: "canton:devnet",
      }),
    ).resolves.toBeDefined();
    expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
    expect(env.policy.authorize).not.toHaveBeenCalled();
  });

  it("refuses a single-key owner for a quorum config, and a quorum owner for a single-key config", async () => {
    const env = await setup();
    env.privy.adapter.findWalletByExternalId.mockImplementation(
      async ({ externalId }) => ({
        walletId: "org-wallet",
        externalId,
        address: env.key.address,
        publicKeyBase64: env.key.publicKeyBase64,
        ownerAuthorizationPublicKeyDerBase64: env.appKey.publicKeyDerBase64,
        additionalSignerIds: [],
        policyIds: ["policy-1"],
      }),
    );
    await expect(
      createCantonPrivyCip103Provider({
        ...env.base(ALICE),
        networkId: "canton:devnet",
      }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });

    const single = await setup();
    const { keyQuorum: _keyQuorum, ...singleKeyWallet } = single.wallet;
    await expect(
      createCantonPrivyCip103Provider({
        ...single.base(ALICE),
        wallet: singleKeyWallet,
        networkId: "canton:devnet",
      }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
  });

  it("refuses an invalid quorum config before Privy is asked", async () => {
    const env = await setup();
    for (const keyQuorum of [
      { ...env.quorum, threshold: 0 },
      { ...env.quorum, threshold: 5 },
      { ...env.quorum, userIds: [ALICE, ALICE] },
      { ...env.quorum, authorizationPublicKeysDerBase64: ["not-a-key"] },
      { ...env.quorum, extra: true },
    ]) {
      await expect(
        createCantonPrivyCip103Provider({
          ...env.base(ALICE),
          wallet: {
            ...env.wallet,
            keyQuorum: keyQuorum as PrivyKeyQuorumOwner,
          },
          networkId: "canton:devnet",
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
  });

  it("refuses a missing authorization key on a quorum wallet as AUTHORIZATION_KEY_UNAVAILABLE, never a TypeError", async () => {
    const env = await setup();
    for (const authorizationKey of [undefined, "not-a-key"]) {
      await expect(
        createCantonPrivyCip103Provider({
          ...env.base(ALICE),
          wallet: {
            ...env.wallet,
            authorizationKey: authorizationKey as never,
          },
          networkId: "canton:devnet",
          approvals: {
            users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }],
          },
        }),
      ).rejects.toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
    }
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
  });

  it("refuses to create a single-key wallet with additionalSignerIds before Privy creates anything", async () => {
    const env = await setup();
    const { keyQuorum: _keyQuorum, ...singleKey } = env.wallet;
    env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
    await expect(
      onboardCantonPrivyParty({
        ...env.base(ALICE),
        wallet: { ...singleKey, additionalSignerIds: ["kq-delegate"] },
        allowCreate: true,
        partyHint: "acme",
        requestId: "onboard-single",
      }),
    ).rejects.toMatchObject({ code: "MANAGED_WALLET_REQUIRES_RECOVERY" });
    expect(env.privy.adapter.createWallet).not.toHaveBeenCalled();
  });
});

describe("organization wallet creation", () => {
  const onboard = (
    env: Awaited<ReturnType<typeof setup>>,
    wallet: CantonPrivyManagedWallet = env.wallet,
  ) =>
    onboardCantonPrivyParty({
      ...env.base(ALICE),
      wallet,
      allowCreate: true,
      partyHint: "acme",
      requestId: "onboard-acme",
      approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
    });

  it("creates a missing organization wallet owned by the quorum, with its signers and policies, then onboards", async () => {
    const env = await setup();
    env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
    env.privy.setAdditionalSigners(["kq-delegate"]);
    const wallet = { ...env.wallet, additionalSignerIds: ["kq-delegate"] };
    await expect(onboard(env, wallet)).resolves.toMatchObject({
      partyId: env.partyId,
      outcome: "created",
    });
    expect(env.privy.adapter.createKeyQuorumWallet).toHaveBeenCalledTimes(1);
    expect(env.privy.adapter.createKeyQuorumWallet).toHaveBeenCalledWith(
      expect.objectContaining({
        externalId: expect.any(String),
        displayName: "Acme treasury",
        ownerKeyQuorumId: "kq-acme",
        additionalSignerIds: ["kq-delegate"],
        policyIds: ["policy-1"],
        idempotencyKey: expect.any(String),
      }),
    );
    expect(env.privy.adapter.createWallet).not.toHaveBeenCalled();
    expect(env.policy.authorize).toHaveBeenCalledTimes(1);
    expect(env.privy.adapter.rawSign).toHaveBeenCalledTimes(1);
    expect(env.partyLedger.allocate).toHaveBeenCalledTimes(1);
  });

  it("ends onboarding on cancellation when the wallet adapter ignores the signal and never answers", async () => {
    for (const stalled of [
      "findWalletByExternalId",
      "createKeyQuorumWallet",
    ] as const) {
      const env = await setup();
      const controller = new AbortController();
      if (stalled === "createKeyQuorumWallet") {
        env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
      }
      const adapterMethod = env.privy.adapter[stalled] as unknown as {
        mockImplementationOnce: (impl: () => Promise<never>) => void;
      };
      adapterMethod.mockImplementationOnce(() => {
        queueMicrotask(() => controller.abort());
        return new Promise<never>(() => undefined);
      });
      const outcome = await Promise.race([
        onboardCantonPrivyParty({
          ...env.base(ALICE),
          allowCreate: true,
          partyHint: "acme",
          requestId: "onboard-acme",
          approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
          signal: controller.signal,
        }).catch((caught: unknown) => caught),
        new Promise((resolve) => setTimeout(() => resolve("hung"), 500)),
      ]);
      expect(outcome, stalled).toMatchObject({ code: "SIGNING_ABORTED" });
      expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
      expect(env.partyLedger.allocate).not.toHaveBeenCalled();
    }
  });

  it("refuses a created organization wallet whose metadata differs, before the policy, any signature or the allocation", async () => {
    type Change = (
      quorum: PrivyKeyQuorumOwner,
      appKeyDer: string,
    ) => Readonly<Record<string, unknown>>;
    const variants: readonly [string, Change, string][] = [
      [
        "another quorum",
        (quorum) => ({
          ownerKeyQuorum: { ...quorum, keyQuorumId: "kq-other" },
        }),
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        "another threshold",
        (quorum) => ({ ownerKeyQuorum: { ...quorum, threshold: 3 } }),
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        "other members",
        (quorum) => ({ ownerKeyQuorum: { ...quorum, userIds: [ALICE, BOB] } }),
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        "an extra signer",
        () => ({ additionalSignerIds: ["kq-unexpected"] }),
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        "a single-key owner",
        (_quorum, appKeyDer) => ({
          ownerKeyQuorum: undefined,
          ownerAuthorizationPublicKeyDerBase64: appKeyDer,
        }),
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        "other policies",
        () => ({ policyIds: ["policy-2"] }),
        "WALLET_POLICY_MISMATCH",
      ],
    ];
    for (const [label, change, code] of variants) {
      const env = await setup();
      env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
      env.privy.adapter.createKeyQuorumWallet.mockImplementationOnce(
        async (input) => {
          const quorum = { ...env.quorum, keyQuorumId: input.ownerKeyQuorumId };
          const base = {
            walletId: "org-wallet",
            externalId: input.externalId,
            address: env.key.address,
            publicKeyBase64: env.key.publicKeyBase64,
            ownerKeyQuorum: quorum,
            additionalSignerIds: [...input.additionalSignerIds],
            policyIds: [...input.policyIds],
            ...change(quorum, env.appKey.publicKeyDerBase64),
          };
          // A field the variant sets to undefined is absent from Privy's answer.
          return Object.fromEntries(
            Object.entries(base).filter(([, value]) => value !== undefined),
          ) as unknown as PrivyManagedWalletRecord;
        },
      );
      await expect(onboard(env), label).rejects.toMatchObject({ code });
      expect(
        env.privy.adapter.createKeyQuorumWallet,
        label,
      ).toHaveBeenCalledTimes(1);
      expect(env.policy.authorize, label).not.toHaveBeenCalled();
      expect(env.privy.adapter.rawSign, label).not.toHaveBeenCalled();
      expect(env.partyLedger.generateTopology, label).not.toHaveBeenCalled();
      expect(env.partyLedger.allocate, label).not.toHaveBeenCalled();
    }
  });

  it("cannot create an organization wallet without the adapter's createKeyQuorumWallet", async () => {
    const env = await setup();
    env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
    const { createKeyQuorumWallet: _create, ...adapter } = env.privy.adapter;
    await expect(
      onboard(env, { ...env.wallet, privy: adapter }),
    ).rejects.toMatchObject({ code: "MANAGED_WALLET_REQUIRES_RECOVERY" });
    expect(env.privy.adapter.createWallet).not.toHaveBeenCalled();
    expect(env.policy.authorize).not.toHaveBeenCalled();
  });
});

describe("synchronous quorum signing", () => {
  it("signs with a 1-of-1 quorum whose only member is the app's key", async () => {
    const env = await setup({ users: [], threshold: 1 });
    const provider = await createCantonPrivyCip103Provider({
      ...env.base("job"),
      networkId: "canton:devnet",
    });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "accept-1" },
      }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    expect(env.privy.adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({
        quorum: { authorizationKeyRefs: [env.appKey.keyRef], userJwts: [] },
      }),
    );
    expect(env.authorizeActor.mock.calls.map(([call]) => call.action)).toEqual([
      "propose",
      "execute",
    ]);
  });

  it("signs a 2-of-3 with the app's key and one member's JWT as the authorization context", async () => {
    const env = await setup();
    const provider = await createCantonPrivyCip103Provider({
      ...env.base(ALICE),
      networkId: "canton:devnet",
      approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
    });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "accept-2" },
      }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    expect(env.privy.adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({
        quorum: {
          authorizationKeyRefs: [env.appKey.keyRef],
          userJwts: [JWTS[ALICE]],
        },
      }),
    );
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("signs a 2-of-3 with two members' JWTs when the app's key is not a member", async () => {
    const env = await setup({ appKeyMember: false });
    const provider = await createCantonPrivyCip103Provider({
      ...env.base(BOB),
      networkId: "canton:devnet",
      approvals: {
        users: [
          { userId: ALICE, jwt: JWTS[ALICE] as string },
          { userId: BOB, jwt: JWTS[BOB] as string },
        ],
      },
    });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "accept-3" },
      }),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    expect(env.privy.adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({
        quorum: {
          authorizationKeyRefs: [],
          userJwts: [JWTS[ALICE], JWTS[BOB]],
        },
      }),
    );
  });

  it("refuses too few approvals before the policy or Privy is asked, and never quotes a JWT", async () => {
    const env = await setup({ appKeyMember: false });
    const provider = await createCantonPrivyCip103Provider({
      ...env.base(ALICE),
      networkId: "canton:devnet",
      approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
    });
    const error = (await provider
      .request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "accept-4" },
      })
      .catch((caught: unknown) => caught)) as CantonPrivyCip103Error;
    expect(error).toMatchObject({
      code: -32000,
      data: {
        submitted: false,
        backendCode: "QUORUM_APPROVALS_INSUFFICIENT",
      },
    });
    expect(
      JSON.stringify({ message: error.message, data: error.data }),
    ).not.toContain("jwt.");
    expect(env.policy.authorize).not.toHaveBeenCalled();
    expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses a message with too few approvals as -32000 with the backend code, before the policy or Privy is asked", async () => {
    const env = await setup({ appKeyMember: false });
    const provider = await createCantonPrivyCip103Provider({
      ...env.base(ALICE),
      networkId: "canton:devnet",
      allowMessage: () => true,
      approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
    });
    const error = (await provider
      .request({
        method: "signMessage",
        params: { message: `Acme treasury ownership ${"x".repeat(40)}` },
      })
      .catch((caught: unknown) => caught)) as CantonPrivyCip103Error;
    expect(error).toMatchObject({
      code: -32000,
      data: { backendCode: "QUORUM_APPROVALS_INSUFFICIENT" },
    });
    expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
  });

  it("refuses an approval from a user who is not a member", async () => {
    const env = await setup();
    await expect(
      createCantonPrivyCip103Provider({
        ...env.base(ALICE),
        networkId: "canton:devnet",
        approvals: {
          users: [{ userId: MALLORY, jwt: JWTS[MALLORY] as string }],
        },
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.not.stringContaining("jwt."),
    });
  });

  it("refuses a caller the organization hook does not allow, before anything is signed", async () => {
    const env = await setup();
    const provider = await createCantonPrivyCip103Provider({
      ...env.base(MALLORY),
      networkId: "canton:devnet",
      approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
    });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "accept-5" },
      }),
    ).rejects.toMatchObject({
      data: { submitted: false, backendCode: 4100 },
    });
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
  });

  it("onboards an organization's party with quorum approvals", async () => {
    const env = await setup();
    await expect(
      onboardCantonPrivyParty({
        ...env.base(ALICE),
        allowCreate: false,
        partyHint: "acme",
        requestId: "onboard-acme",
        approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
      }),
    ).resolves.toMatchObject({ partyId: env.partyId, outcome: "created" });
    // Recovery signs nothing, so it needs no approvals.
    await expect(
      onboardCantonPrivyParty({
        ...env.base(ALICE),
        allowCreate: false,
        partyHint: "acme",
        requestId: "onboard-acme",
      }),
    ).resolves.toMatchObject({ partyId: env.partyId, outcome: "recovered" });
    expect(env.privy.adapter.rawSign).toHaveBeenCalledTimes(1);
  });
});

describe("late rejections after an abort", () => {
  /** Unhandled rejections seen while `run` and the late failures it starts settle. */
  async function unhandledDuring(run: () => Promise<unknown>) {
    const seen: unknown[] = [];
    const record = (reason: unknown) => seen.push(reason);
    process.on("unhandledRejection", record);
    try {
      await run().catch(() => undefined);
      await new Promise((resolve) => setTimeout(resolve, 20));
    } finally {
      process.off("unhandledRejection", record);
    }
    return seen;
  }

  it("handles rawSign's late failure when the abort is raised inside rawSign", async () => {
    const env = await setup({ users: [], threshold: 1 });
    const controller = new AbortController();
    let aborted = false;
    // A plain function, not a mock: a mock tracks the promise it returns and so would handle its rejection itself.
    const rawSign: PrivyManagedWalletAdapter["rawSign"] = (request) => {
      controller.abort();
      aborted = request.signal?.aborted === true;
      return new Promise((_, reject) =>
        setTimeout(() => reject(new Error("late rawSign failure")), 0),
      );
    };
    const provider = await createCantonPrivyCip103Provider({
      ...env.base("job"),
      wallet: { ...env.wallet, privy: { ...env.privy.adapter, rawSign } },
      networkId: "canton:devnet",
      signal: controller.signal,
    });
    const seen = await unhandledDuring(() =>
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "late-1" },
      }),
    );
    expect(aborted).toBe(true);
    expect(seen).toEqual([]);
  });

  it("handles the backend's late failure when the abort is raised inside handle", async () => {
    const env = await setup({ appKeyMember: false });
    const controller = new AbortController();
    const backend = {
      handle: () => {
        controller.abort();
        return new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("late backend failure")), 0),
        );
      },
    } as unknown as typeof env.backend;
    const seen = await unhandledDuring(() =>
      proposeCantonPrivyOrganizationTransaction({
        ...env.base(ALICE, backend),
        ttlMs: HOUR,
        command: mintOfferCommand(),
        signal: controller.signal,
      }),
    );
    expect(seen).toEqual([]);
  });
});

describe("approval over time (Privy intents)", () => {
  async function propose(
    env: Awaited<ReturnType<typeof setup>>,
    ttlMs = 4 * HOUR,
  ) {
    const status = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs,
      command: mintOfferCommand(),
      commandId: "org-accept-1",
    });
    expect(status.status).toBe("pending");
    // Stored by the app (JSON) and read back on another instance.
    return JSON.parse(
      JSON.stringify(status.ticket),
    ) as CantonPrivyOrganizationTicket;
  }

  it("proposes, waits, and executes once two of three members approved, resumed on another instance", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    expect(env.policy.authorize).toHaveBeenCalledTimes(1);
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenCalledWith(
      expect.objectContaining({
        walletId: "org-wallet",
        payloadHex: ticket.prepared.payloadHex,
        expiresAt: new Date(NOW + 4 * HOUR).toISOString(),
      }),
    );
    expect(
      Date.parse(ticket.prepared.expiresAt) -
        Date.parse(ticket.prepared.issuedAt),
    ).toBe(4 * HOUR);

    // Another instance: same secret, its own replay store, nothing in memory from the proposal.
    const other = await env.makeBackend();
    env.advance(HOUR);
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job", other),
        ticket,
      }),
    ).resolves.toMatchObject({
      status: "pending",
      intentStatus: "pending",
      approvals: [{ threshold: 2, approved: 0 }],
    });
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE, other),
        ticket,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    env.advance(2 * HOUR);
    const executed = await approveCantonPrivyOrganizationTransaction({
      ...env.base(CAROL),
      ticket,
      approval: { userId: CAROL, jwt: JWTS[CAROL] as string },
    });
    expect(executed).toMatchObject({
      status: "executed",
      commandId: "org-accept-1",
      updateId: "update-1",
    });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    const submitted = env.ledger.executeSubmissionAndWait.mock.calls[0]?.[0];
    // The exact prepared transaction, deduplicated for the operation's whole life.
    const preparedByLedger =
      await env.ledger.prepareSubmission.mock.results[0]?.value;
    expect(submitted).toMatchObject({
      partyId: env.partyId,
      // Exactly the bytes the ledger prepared, whose hash the backend recomputed and the quorum signed.
      preparedTransaction: preparedByLedger.preparedTransaction,
      deduplicationPeriodMs:
        4 * HOUR + CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS,
    });
    expect(
      env.authorizeActor.mock.calls.map(([call]) => [
        call.action,
        call.auth.userId,
      ]),
    ).toEqual([
      ["propose", ALICE],
      ["approve", ALICE],
      ["approve", CAROL],
      ["execute", CAROL],
    ]);
  });

  it("reports a cancellation while the backend executes as outcome unknown (-32002), never as not submitted", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    const controller = new AbortController();
    // The ledger has the submission and never answers; the caller gives up meanwhile.
    env.ledger.executeSubmissionAndWait.mockImplementationOnce(() => {
      queueMicrotask(() => controller.abort());
      return new Promise(() => undefined);
    });
    const error = (await approveCantonPrivyOrganizationTransaction({
      ...env.base(CAROL),
      ticket,
      approval: { userId: CAROL, jwt: JWTS[CAROL] as string },
      signal: controller.signal,
    }).catch((caught: unknown) => caught)) as CantonPrivyCip103Error;
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    expect(error).toBeInstanceOf(CantonPrivyCip103Error);
    expect(error.code).toBe(-32002);
    expect(error.data?.["submitted"]).not.toBe(false);
  });

  it("keeps an abort found before execute is dispatched as not submitted", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    const controller = new AbortController();
    controller.abort();
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(CAROL),
        ticket,
        approval: { userId: CAROL, jwt: JWTS[CAROL] as string },
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED" });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses a replay: a second resume after execution is outcome unknown, never a second submission", async () => {
    const shared = createInMemoryCantonPrivyReplayStore();
    const env = await setup({ appKeyMember: false, replayStore: shared });
    const ticket = await propose(env);
    for (const userId of [ALICE, BOB]) {
      await approveCantonPrivyOrganizationTransaction({
        ...env.base(userId),
        ticket,
        approval: { userId, jwt: JWTS[userId] as string },
      });
    }
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    const other = await env.makeBackend(shared);
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job", other),
        ticket,
      }),
    ).rejects.toMatchObject({ code: -32002 });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses a rejected intent once the backend closed the operation: nothing is signed or submitted", async () => {
    const env = await setup({ appKeyMember: false });
    // Rejected in Privy's dashboard: the first resume that sees it closes the operation and reports the rejection.
    const ticket = await propose(env);
    await env.privy.adapter.rejectIntent({ intentId: ticket.intentId });
    await expect(
      resumeCantonPrivyOrganizationTransaction({ ...env.base("job"), ticket }),
    ).rejects.toMatchObject({ code: "USER_REJECTED" });
    // The replay store cannot tell that close from an execute, so a later call is outcome unknown.
    await expect(
      resumeCantonPrivyOrganizationTransaction({ ...env.base("job"), ticket }),
    ).rejects.toMatchObject({
      code: -32002,
      message:
        "This operation was already closed or submitted; its outcome is unknown.",
    });

    // Rejected through the app: the rejection closes it at once.
    const second = await propose(env);
    await rejectCantonPrivyOrganizationTransaction({
      ...env.base(BOB),
      ticket: second,
    });
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket: second,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).rejects.toMatchObject({ code: -32002 });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("reports a stale pending read after expiry as outcome unknown when the final approval executed meanwhile", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, HOUR);
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    // A job's read starts while the intent is still pending...
    const stale = await env.privy.adapter.getIntent({
      intentId: ticket.intentId,
    });
    expect(stale.status).toBe("pending");
    // ...BOB's final approval executes it before expiry...
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(BOB),
        ticket,
        approval: { userId: BOB, jwt: JWTS[BOB] as string },
      }),
    ).resolves.toMatchObject({ status: "executed" });
    // ...and the job's pending answer arrives after expiry.
    env.advance(HOUR);
    env.privy.adapter.getIntent.mockResolvedValueOnce(stale);
    const error = (await resumeCantonPrivyOrganizationTransaction({
      ...env.base("job"),
      ticket,
    }).catch((caught: unknown) => caught)) as CantonPrivyCip103Error;
    expect(error).toBeInstanceOf(CantonPrivyCip103Error);
    expect(error.code).toBe(-32002);
    expect(error.data?.["submitted"]).not.toBe(false);
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("judges an unsigned end by the operation, not one intent: a duplicate intent that executed makes it outcome unknown", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    // A second intent over the same prepared hash (a retried creation, or one made outside the app).
    const duplicate = await env.privy.adapter.createRawSignIntent!({
      walletId: "org-wallet",
      payloadHex: ticket.prepared.payloadHex,
      expiresAt: ticket.prepared.expiresAt,
      idempotencyKey: "duplicate",
    });
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent!({
        intentId: duplicate.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: { ...ticket, intentId: duplicate.intentId },
      }),
    ).resolves.toMatchObject({ status: "executed" });
    // The ticket's own intent then ends unsigned: that does not mean nothing was submitted.
    await env.privy.adapter.rejectIntent!({ intentId: ticket.intentId });
    for (const call of [
      () =>
        resumeCantonPrivyOrganizationTransaction({
          ...env.base("job"),
          ticket,
        }),
      () =>
        rejectCantonPrivyOrganizationTransaction({ ...env.base(BOB), ticket }),
    ]) {
      const error = (await call().catch(
        (caught: unknown) => caught,
      )) as CantonPrivyCip103Error;
      expect(error).toBeInstanceOf(CantonPrivyCip103Error);
      expect(error.code).toBe(-32002);
      expect(error.data?.["submitted"]).not.toBe(false);
    }
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);

    // The other order: once a rejection closed the operation, a duplicate intent's signature executes nothing.
    const closed = await propose(env);
    await rejectCantonPrivyOrganizationTransaction({
      ...env.base(BOB),
      ticket: closed,
    });
    const late = await env.privy.adapter.createRawSignIntent!({
      walletId: "org-wallet",
      payloadHex: closed.prepared.payloadHex,
      expiresAt: closed.prepared.expiresAt,
      idempotencyKey: "late",
    });
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent!({
        intentId: late.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: { ...closed, intentId: late.intentId },
      }),
    ).rejects.toMatchObject({ code: -32002 });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses an expired intent and an expired prepared operation", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, HOUR);
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    env.advance(HOUR);
    await expect(
      resumeCantonPrivyOrganizationTransaction({ ...env.base("job"), ticket }),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    // The backend refuses a late approval of the expired operation before Privy is asked. An expired token cannot show
    // that the operation never executed, so it is outcome unknown, never "not submitted".
    const late = (await approveCantonPrivyOrganizationTransaction({
      ...env.base(BOB),
      ticket,
      approval: { userId: BOB, jwt: JWTS[BOB] as string },
    }).catch((caught: unknown) => caught)) as CantonPrivyCip103Error;
    expect(late).toBeInstanceOf(CantonPrivyCip103Error);
    expect(late.code).toBe(-32002);
    expect(late.data?.["submitted"]).not.toBe(false);
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("reports a repeated approval, rejection or resume after an executed operation expired as outcome unknown (-32002)", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, HOUR);
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    // The final approval executes, but its answer is lost; the caller retries after the operation expired.
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(BOB),
        ticket,
        approval: { userId: BOB, jwt: JWTS[BOB] as string },
      }),
    ).resolves.toMatchObject({ status: "executed" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    env.advance(HOUR);
    const retries: (() => Promise<unknown>)[] = [
      () =>
        approveCantonPrivyOrganizationTransaction({
          ...env.base(BOB),
          ticket,
          approval: { userId: BOB, jwt: JWTS[BOB] as string },
        }),
      () =>
        rejectCantonPrivyOrganizationTransaction({ ...env.base(BOB), ticket }),
      () =>
        resumeCantonPrivyOrganizationTransaction({
          ...env.base("job"),
          ticket,
        }),
    ];
    for (const retry of retries) {
      const error = (await retry().catch(
        (caught: unknown) => caught,
      )) as CantonPrivyCip103Error;
      expect(error).toBeInstanceOf(CantonPrivyCip103Error);
      expect(error.code).toBe(-32002);
      expect(error.data?.["submitted"]).not.toBe(false);
    }
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("leaves no abort listener behind when a long-lived signal polls a proposal", async () => {
    const env = await setup({ appKeyMember: false });
    const controller = new AbortController();
    const { signal } = controller;
    let listeners = 0;
    const add = signal.addEventListener.bind(signal);
    const remove = signal.removeEventListener.bind(signal);
    signal.addEventListener = ((type: string, ...rest: [never, never]) => {
      if (type === "abort") listeners += 1;
      add(type, ...rest);
    }) as typeof signal.addEventListener;
    signal.removeEventListener = ((type: string, ...rest: [never, never]) => {
      if (type === "abort") listeners -= 1;
      remove(type, ...rest);
    }) as typeof signal.removeEventListener;
    const status = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      command: mintOfferCommand(),
      signal,
    });
    for (let poll = 0; poll < 5; poll += 1) {
      await expect(
        resumeCantonPrivyOrganizationTransaction({
          ...env.base("job"),
          ticket: status.ticket,
          signal,
        }),
      ).resolves.toMatchObject({ status: "pending" });
    }
    expect(listeners).toBe(0);
  });

  it("refuses a caller who is not a member to propose, approve or execute", async () => {
    const env = await setup({ appKeyMember: false });
    await expect(
      proposeCantonPrivyOrganizationTransaction({
        ...env.base(MALLORY),
        ttlMs: HOUR,
        command: mintOfferCommand(),
      }),
    ).rejects.toMatchObject({ code: 4100, data: { submitted: false } });
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();

    const ticket = await propose(env);
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(MALLORY),
        ticket,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).rejects.toMatchObject({ code: 4100 });
    await expect(
      rejectCantonPrivyOrganizationTransaction({
        ...env.base(MALLORY),
        ticket,
      }),
    ).rejects.toMatchObject({ code: 4100 });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();

    // The members approve in Privy's own dashboard, outside the app.
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent({
        intentId: ticket.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    // Signed at Privy, but the backend refuses MALLORY's execute before claiming it...
    const before = env.authorizeActor.mock.calls.length;
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base(MALLORY),
        ticket,
      }),
    ).rejects.toMatchObject({ code: 4100, data: { submitted: false } });
    expect(env.authorizeActor.mock.calls.length).toBe(before + 1);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    // ...so an allowed caller can still execute it.
    await expect(
      resumeCantonPrivyOrganizationTransaction({ ...env.base(BOB), ticket }),
    ).resolves.toMatchObject({ status: "executed" });
  });

  it("denies by default: a hook that throws or answers anything but true refuses", async () => {
    for (const authorizeActor of [
      () => {
        throw new Error("directory down");
      },
      () => "yes" as unknown as boolean,
      () => false,
    ]) {
      const env = await setup({ authorizeActor });
      await expect(
        proposeCantonPrivyOrganizationTransaction({
          ...env.base(ALICE),
          ttlMs: HOUR,
          command: mintOfferCommand(),
        }),
      ).rejects.toMatchObject({ code: 4100 });
    }
  });

  it("refuses a signature Privy returns that is not the party's key over the prepared hash", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    env.privy.setSigningKey(await createEd25519Key("mallory"));
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(BOB),
        ticket,
        approval: { userId: BOB, jwt: JWTS[BOB] as string },
      }),
    ).rejects.toMatchObject({ code: "PRIVY_SIGNATURE_INVALID" });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses a tampered ticket: another intent, another wallet, or a forged binding token", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    // A second proposal: its intent signs another hash.
    const second = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      command: mintOfferCommand("00d2"),
      commandId: "org-accept-2",
    });
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket: { ...ticket, intentId: second.ticket.intentId },
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: { ...ticket, walletId: "other-wallet" },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    const [prefix, body, mac] = ticket.prepared.bindingToken.split(".");
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket: {
          ...ticket,
          prepared: {
            ...ticket.prepared,
            bindingToken: `${prefix}.${body}.${(mac ?? "").slice(0, -2)}AA`,
          },
        },
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).rejects.toMatchObject({ code: 4100 });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("acts only on the intent of the backend-authenticated payload: a ticket whose intent and payload were swapped is refused", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    // A second proposal on the same wallet: its intent signs another hash.
    const second = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      command: mintOfferCommand("00d2"),
      commandId: "org-accept-2",
    });
    // The first ticket's binding token, operation and request IDs, with the second's intent and both payload encodings.
    const swapped: CantonPrivyOrganizationTicket = {
      ...ticket,
      intentId: second.ticket.intentId,
      prepared: {
        ...ticket.prepared,
        payloadHex: second.ticket.prepared.payloadHex,
        payloadBase64: second.ticket.prepared.payloadBase64,
      },
    };
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket: swapped,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    await expect(
      rejectCantonPrivyOrganizationTransaction({
        ...env.base(BOB),
        ticket: swapped,
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
    expect(env.privy.intents.get(second.ticket.intentId)?.status).toBe(
      "pending",
    );

    // Once the members approved the second intent at Privy, the swapped ticket still executes nothing:
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent({
        intentId: second.ticket.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    // A resume authenticates the ticket first, so the swap is refused before Privy's signature is even used.
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: swapped,
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();

    // A swapped ticket whose borrowed intent ended unsigned cannot close the first operation either.
    const third = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      command: mintOfferCommand("00d3"),
      commandId: "org-accept-3",
    });
    await env.privy.adapter.rejectIntent({ intentId: third.ticket.intentId });
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: {
          ...ticket,
          intentId: third.ticket.intentId,
          prepared: {
            ...ticket.prepared,
            payloadHex: third.ticket.prepared.payloadHex,
            payloadBase64: third.ticket.prepared.payloadBase64,
          },
        },
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    // The first operation is still open: its own approvals execute it.
    for (const userId of [ALICE, BOB]) {
      await approveCantonPrivyOrganizationTransaction({
        ...env.base(userId),
        ticket,
        approval: { userId, jwt: JWTS[userId] as string },
      });
    }
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("reports a duplicate intent of a closed operation as outcome unknown, not pending, when the store can tell", async () => {
    for (const readable of [true, false]) {
      const inner = createInMemoryCantonPrivyReplayStore();
      const env = await setup({
        appKeyMember: false,
        // Without isClaimed, the store can only claim: the duplicate stays pending until its own execute.
        replayStore: readable ? inner : { claim: inner.claim },
      });
      const ticket = await propose(env);
      const duplicate = await env.privy.adapter.createRawSignIntent!({
        walletId: "org-wallet",
        payloadHex: ticket.prepared.payloadHex,
        expiresAt: ticket.prepared.expiresAt,
        idempotencyKey: "duplicate",
      });
      // The ticket's own intent is rejected, which closes the operation.
      await rejectCantonPrivyOrganizationTransaction({
        ...env.base(BOB),
        ticket,
      });
      const other = { ...ticket, intentId: duplicate.intentId };
      const resumed = resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: other,
      });
      const approved = approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket: other,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      });
      if (readable) {
        await expect(resumed).rejects.toMatchObject({
          code: -32002,
          message:
            "This operation was already closed or submitted; its outcome is unknown.",
        });
        await expect(approved).rejects.toMatchObject({ code: -32002 });
        expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
      } else {
        await expect(resumed).resolves.toMatchObject({ status: "pending" });
        await expect(approved).resolves.toMatchObject({ status: "pending" });
      }
      expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    }
  });

  it("sees an abort raised inside the intent adapter's call instead of hanging", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    const controller = new AbortController();
    env.privy.adapter.getIntent.mockImplementationOnce(() => {
      controller.abort();
      return new Promise<never>(() => undefined);
    });
    const outcome = await Promise.race([
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket,
        signal: controller.signal,
      }).catch((caught: unknown) => caught),
      new Promise((resolve) => setTimeout(() => resolve("hung"), 500)),
    ]);
    expect(outcome).toMatchObject({ code: "SIGNING_ABORTED" });

    // The same for the wallet's policy.
    const policyController = new AbortController();
    vi.mocked(env.policy.authorize).mockImplementationOnce(() => {
      policyController.abort();
      return new Promise<never>(() => undefined);
    });
    const proposed = await Promise.race([
      proposeCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ttlMs: HOUR,
        command: mintOfferCommand("00d9"),
        signal: policyController.signal,
      }).catch((caught: unknown) => caught),
      new Promise((resolve) => setTimeout(() => resolve("hung"), 500)),
    ]);
    expect(proposed).toMatchObject({ code: "SIGNING_ABORTED" });
  });

  it("answers a rejection after the final approval executed as outcome unknown (-32002), with or without isClaimed", async () => {
    for (const readable of [true, false]) {
      const inner = createInMemoryCantonPrivyReplayStore();
      const env = await setup({
        appKeyMember: false,
        replayStore: readable ? inner : { claim: inner.claim },
      });
      const ticket = await propose(env);
      // A duplicate intent over the same hash, still pending.
      const duplicate = await env.privy.adapter.createRawSignIntent!({
        walletId: "org-wallet",
        payloadHex: ticket.prepared.payloadHex,
        expiresAt: ticket.prepared.expiresAt,
        idempotencyKey: "duplicate",
      });
      for (const userId of [ALICE, BOB]) {
        await approveCantonPrivyOrganizationTransaction({
          ...env.base(userId),
          ticket,
          approval: { userId, jwt: JWTS[userId] as string },
        });
      }
      expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
      // Before expiry, a member rejects the executed ticket: never a plain conflict.
      const error = (await rejectCantonPrivyOrganizationTransaction({
        ...env.base(CAROL),
        ticket,
      }).catch((caught: unknown) => caught)) as CantonPrivyCip103Error;
      expect(error).toBeInstanceOf(CantonPrivyCip103Error);
      expect(error.code).toBe(-32002);
      expect(error.data?.["submitted"]).not.toBe(false);
      expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
      // The dangling duplicate is still rejected at Privy, and the answer is -32002 too.
      await expect(
        rejectCantonPrivyOrganizationTransaction({
          ...env.base(CAROL),
          ticket: { ...ticket, intentId: duplicate.intentId },
        }),
      ).rejects.toMatchObject({ code: -32002 });
      expect(env.privy.intents.get(duplicate.intentId)?.status).toBe(
        "rejected",
      );
      expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    }
  });

  it("answers -32002, not a conflict, when Privy leaves a claimed operation's duplicate intent unrejected", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    const duplicate = await env.privy.adapter.createRawSignIntent!({
      walletId: "org-wallet",
      payloadHex: ticket.prepared.payloadHex,
      expiresAt: ticket.prepared.expiresAt,
      idempotencyKey: "duplicate",
    });
    for (const userId of [ALICE, BOB]) {
      await approveCantonPrivyOrganizationTransaction({
        ...env.base(userId),
        ticket,
        approval: { userId, jwt: JWTS[userId] as string },
      });
    }
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    // Privy answers the reject with a status other than rejected (here processing) for the dangling duplicate.
    for (const status of [
      "processing",
      "expired",
      "failed",
      "dismissed",
    ] as const) {
      const view = await env.privy.adapter.getIntent!({
        intentId: duplicate.intentId,
      });
      env.privy.adapter.rejectIntent!.mockImplementationOnce(async () => ({
        ...view,
        status,
      }));
      const error = (await rejectCantonPrivyOrganizationTransaction({
        ...env.base(CAROL),
        ticket: { ...ticket, intentId: duplicate.intentId },
      }).catch((caught: unknown) => caught)) as CantonPrivyCip103Error;
      expect(error).toBeInstanceOf(CantonPrivyCip103Error);
      expect(error.code).toBe(-32002);
    }
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("never closes a live operation because of a ticket's tampered expiresAt", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, HOUR);
    env.advance(10 * 60_000);
    // Still pending at Privy and live for 50 minutes; the ticket claims it expired 5 minutes after issuance.
    const tampered: CantonPrivyOrganizationTicket = {
      ...ticket,
      prepared: {
        ...ticket.prepared,
        expiresAt: new Date(NOW + 5 * 60_000).toISOString(),
      },
    };
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: tampered,
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    // The backend decides expiry from the authenticated token by its own clock, whatever the caller says.
    const account = {
      partyId: env.partyId,
      publicKeyBase64: env.key.publicKeyBase64,
    };
    const close = await env.backend.handle(
      {
        protocol: "canton-privy-cip103",
        version: 1,
        op: "organizationAction",
        account,
        params: {
          action: "close",
          operationId: ticket.prepared.operationId,
          requestId: ticket.prepared.requestId,
          bindingToken: ticket.prepared.bindingToken,
          payloadHex: ticket.prepared.payloadHex,
          intentStatus: "pending",
        },
      },
      { userId: "job" },
    );
    expect(close.body).toMatchObject({
      error: {
        code: -32602,
        message:
          "The prepared operation has not expired, so a pending intent cannot close it.",
        data: { submitted: false },
      },
    });
    // Nor does a close name another hash than the authenticated payload, whatever the intent's status.
    const wrongHash = await env.backend.handle(
      {
        protocol: "canton-privy-cip103",
        version: 1,
        op: "organizationAction",
        account,
        params: {
          action: "close",
          operationId: ticket.prepared.operationId,
          requestId: ticket.prepared.requestId,
          bindingToken: ticket.prepared.bindingToken,
          payloadHex: "00".repeat(32),
          intentStatus: "rejected",
        },
      },
      { userId: "job" },
    );
    expect(wrongHash.body).toMatchObject({
      error: {
        code: -32602,
        message: "The intent is not over the prepared operation's payload.",
      },
    });
    // The operation is still open: the members' approvals execute it.
    for (const userId of [ALICE, BOB]) {
      await approveCantonPrivyOrganizationTransaction({
        ...env.base(userId),
        ticket,
        approval: { userId, jwt: JWTS[userId] as string },
      });
    }
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("asks authorizeActor for close before a terminal intent status closes a live operation; an expired one closes without asking", async () => {
    // MALLORY passes resolveAccount, but authorizeActor refuses her every action.
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, HOUR);
    const account = {
      partyId: env.partyId,
      publicKeyBase64: env.key.publicKeyBase64,
    };
    await expect(
      rejectCantonPrivyOrganizationTransaction({
        ...env.base(MALLORY),
        ticket,
      }),
    ).rejects.toMatchObject({ code: 4100 });
    const close = (userId: string, intentStatus: string) =>
      env.backend.handle(
        {
          protocol: "canton-privy-cip103",
          version: 1,
          op: "organizationAction",
          account,
          params: {
            action: "close",
            operationId: ticket.prepared.operationId,
            requestId: ticket.prepared.requestId,
            bindingToken: ticket.prepared.bindingToken,
            // The operation's own hash: only the hook stands between this caller and the claim.
            payloadHex: ticket.prepared.payloadHex,
            intentStatus,
          },
        },
        { userId },
      );
    for (const intentStatus of ["rejected", "expired", "failed", "dismissed"]) {
      const before = env.authorizeActor.mock.calls.length;
      const refused = await close(MALLORY, intentStatus);
      expect(refused.body).toMatchObject({
        error: {
          code: 4100,
          message: "The caller may not act for this organization.",
          data: { submitted: false },
        },
      });
      expect(
        env.authorizeActor.mock.calls
          .slice(before)
          .map(([call]) => [call.action, call.auth.userId, call.operationId]),
      ).toEqual([["close", MALLORY, ticket.prepared.operationId]]);
    }
    // Nothing was claimed: the members' approvals execute it.
    for (const userId of [ALICE, BOB]) {
      await approveCantonPrivyOrganizationTransaction({
        ...env.base(userId),
        ticket,
        approval: { userId, jwt: JWTS[userId] as string },
      });
    }
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);

    // A second operation: once it has expired by the backend's clock, nobody can execute it, so its close asks no one.
    const { ticket: later } = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      command: mintOfferCommand("00d2"),
      commandId: "org-accept-2",
    });
    env.advance(HOUR + 1);
    const before = env.authorizeActor.mock.calls.length;
    const expired = await env.backend.handle(
      {
        protocol: "canton-privy-cip103",
        version: 1,
        op: "organizationAction",
        account,
        params: {
          action: "close",
          operationId: later.prepared.operationId,
          requestId: later.prepared.requestId,
          bindingToken: later.prepared.bindingToken,
          payloadHex: later.prepared.payloadHex,
          intentStatus: "rejected",
        },
      },
      { userId: MALLORY },
    );
    expect(expired.body).toMatchObject({
      result: { action: "close", operationId: later.prepared.operationId },
    });
    expect(env.authorizeActor.mock.calls.length).toBe(before);
  });

  it("refuses a ticket built from a plain (non-organization) preparation, so the execute hook cannot be skipped", async () => {
    const env = await setup({ appKeyMember: false });
    const account = {
      partyId: env.partyId,
      publicKeyBase64: env.key.publicKeyBase64,
    };
    // A plain prepare for the organization's party: its binding token carries no organization marker.
    const plain = await env.backend.handle(
      {
        protocol: "canton-privy-cip103",
        version: 1,
        op: "prepare",
        account,
        params: { commandId: "plain-1", command: mintOfferCommand() },
      },
      { userId: ALICE },
    );
    expect(plain.status).toBe(200);
    const prepared = (
      plain.body as { result: CantonPrivyOrganizationTicket["prepared"] }
    ).result;
    // Its hash is put to the quorum at Privy, and the members approve it there.
    const intent = await env.privy.adapter.createRawSignIntent!({
      walletId: "org-wallet",
      payloadHex: prepared.payloadHex,
      expiresAt: prepared.expiresAt,
      idempotencyKey: "plain-1",
    });
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent!({
        intentId: intent.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    const ticket: CantonPrivyOrganizationTicket = {
      version: 1,
      walletId: "org-wallet",
      intentId: intent.intentId,
      prepared,
    };
    const before = env.authorizeActor.mock.calls.length;
    for (const userId of [MALLORY, BOB]) {
      await expect(
        resumeCantonPrivyOrganizationTransaction({
          ...env.base(userId),
          ticket,
        }),
      ).rejects.toMatchObject({
        code: -32602,
        message: "The prepared operation is not an organization's.",
        data: { submitted: false },
      });
    }
    expect(env.authorizeActor.mock.calls.length).toBe(before);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("caps an organization operation's lifetime at executeBefore right before issuance, with or without ttlMs", async () => {
    const env = await setup({ authorizeCommand: () => true });
    const account = {
      partyId: env.partyId,
      publicKeyBase64: env.key.publicKeyBase64,
    };
    const party = (digit: string) => `p::1220${digit.repeat(64)}`;
    const transfer = (executeBefore: number): CantonPrivyCip103Command => ({
      ExerciseCommand: {
        templateId: TRANSFER_FACTORY,
        contractId: "00fac",
        choice: "TransferFactory_Transfer",
        choiceArgument: {
          expectedAdmin: party("1"),
          transfer: {
            sender: env.partyId,
            receiver: party("3"),
            amount: "12.5",
            instrumentId: { admin: party("1"), id: "CNTN" },
            requestedAt: new Date(NOW - 60_000).toISOString(),
            executeBefore: new Date(executeBefore).toISOString(),
            inputHoldingCids: ["00c1"],
            meta: { values: {} },
          },
          extraArgs: { context: { values: {} }, meta: { values: {} } },
        },
      },
    });
    const prepare = (
      commandId: string,
      command: CantonPrivyCip103Command,
      organization: { readonly ttlMs?: number },
    ) =>
      env.backend.handle(
        {
          protocol: "canton-privy-cip103",
          version: 1,
          op: "prepare",
          account,
          params: { commandId, command, organization },
        },
        { userId: ALICE },
      );
    const expiresAt = (response: { readonly body: unknown }) =>
      (response.body as { result: { expiresAt: string } }).result.expiresAt;

    // A deadline that has passed, or is less than a second away, is refused before the ledger is asked.
    for (const [index, executeBefore] of [NOW - 1, NOW, NOW + 999].entries()) {
      expect(
        (
          await prepare(`near-${index}`, transfer(executeBefore), {
            ttlMs: HOUR,
          })
        ).body,
      ).toMatchObject({
        error: {
          code: -32602,
          message:
            "The command's executeBefore leaves no time to sign or approve it.",
          data: { submitted: false },
        },
      });
    }
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();

    // A synchronous quorum provider sends `organization: {}`: the backend's own 5-minute lifetime, still capped.
    const soon = NOW + 60_000;
    expect(expiresAt(await prepare("sync-1", transfer(soon), {}))).toBe(
      new Date(soon).toISOString(),
    );

    // Preparation takes 20 minutes: the cap is measured from issuance, not from the request.
    const slow = (ms: number) => {
      const original = env.ledger.prepareSubmission.getMockImplementation()!;
      env.ledger.prepareSubmission.mockImplementationOnce(async (input) => {
        env.advance(ms);
        return original(input);
      });
    };
    const deadline = NOW + HOUR;
    slow(20 * 60_000);
    const late = await prepare("slow-1", transfer(deadline), {
      ttlMs: 2 * HOUR,
    });
    expect(expiresAt(late)).toBe(new Date(deadline).toISOString());

    // Preparation consumed what remained of the window: refused, nothing issued.
    slow(HOUR);
    expect(
      (await prepare("slow-2", transfer(deadline), { ttlMs: 2 * HOUR })).body,
    ).toMatchObject({
      error: {
        code: -32602,
        message: "The command's executeBefore leaves no time to approve it.",
        data: { submitted: false },
      },
    });
  });

  it("refuses an operation whose preparation used up its whole lifetime, with no executeBefore, as not submitted", async () => {
    const env = await setup({ authorizeCommand: () => true });
    const original = env.ledger.prepareSubmission.getMockImplementation()!;
    env.ledger.prepareSubmission.mockImplementationOnce(async (input) => {
      env.advance(2 * HOUR);
      return original(input);
    });
    const response = await env.backend.handle(
      {
        protocol: "canton-privy-cip103",
        version: 1,
        op: "prepare",
        account: {
          partyId: env.partyId,
          publicKeyBase64: env.key.publicKeyBase64,
        },
        params: {
          commandId: "slow-mint",
          command: mintOfferCommand(),
          organization: { ttlMs: 2 * HOUR },
        },
      },
      { userId: ALICE },
    );
    expect(response.body).toMatchObject({
      error: {
        code: -32603,
        message:
          "Preparing the transaction used up its lifetime; nothing was signed.",
        data: { submitted: false },
      },
    });
  });

  it("bounds the lifetime: by the backend's maximum, and by the command's own executeBefore", async () => {
    const env = await setup({ authorizeCommand: () => true });
    await expect(
      proposeCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ttlMs: 25 * HOUR,
        command: mintOfferCommand(),
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    const party = (digit: string) => `p::1220${digit.repeat(64)}`;
    const transfer: CantonPrivyCip103Command = {
      ExerciseCommand: {
        templateId: TRANSFER_FACTORY,
        contractId: "00fac",
        choice: "TransferFactory_Transfer",
        choiceArgument: {
          expectedAdmin: party("1"),
          transfer: {
            sender: env.partyId,
            receiver: party("3"),
            amount: "12.5",
            instrumentId: { admin: party("1"), id: "CNTN" },
            requestedAt: new Date(NOW - 60_000).toISOString(),
            executeBefore: new Date(NOW + HOUR).toISOString(),
            inputHoldingCids: ["00c1"],
            meta: { values: {} },
          },
          extraArgs: { context: { values: {} }, meta: { values: {} } },
        },
      },
    };
    const status = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: 8 * HOUR,
      command: transfer,
    });
    expect(status.status === "pending" && status.expiresAt).toBe(
      new Date(NOW + HOUR).toISOString(),
    );
  });

  it("is refused by a backend without organization support", async () => {
    const env = await setup();
    const plain = await createCantonPrivyCip103Backend<Auth>({
      audience: AUDIENCE,
      secret: SECRET,
      now: env.now,
      ledger: env.ledger,
      resolveAccount: async (_auth, claimed) => claimed,
      authorizeCommand: () => true,
      synchronizerId: SYNCHRONIZER,
    });
    await expect(
      proposeCantonPrivyOrganizationTransaction({
        ...env.base(ALICE, plain),
        ttlMs: HOUR,
        command: mintOfferCommand(),
      }),
    ).rejects.toMatchObject({ code: -32602, data: { submitted: false } });
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("needs a wallet with keyQuorum and the intent methods", async () => {
    const env = await setup();
    const { keyQuorum: _keyQuorum, ...singleKeyWallet } = env.wallet;
    await expect(
      proposeCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        wallet: singleKeyWallet,
        ttlMs: HOUR,
        command: mintOfferCommand(),
      }),
    ).rejects.toBeInstanceOf(CantonPrivyError);
    const { createRawSignIntent: _create, ...adapter } = env.privy.adapter;
    await expect(
      proposeCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        wallet: { ...env.wallet, privy: adapter },
        ttlMs: HOUR,
        command: mintOfferCommand(),
      }),
    ).rejects.toThrowError(/createRawSignIntent/u);
  });
});

describe("organization backend", () => {
  const PROTOCOL = { protocol: "canton-privy-cip103", version: 1 } as const;

  it("serves organizationAction only with organization, and only for an organization's operation", async () => {
    const env = await setup();
    const account = {
      partyId: env.partyId,
      publicKeyBase64: env.key.publicKeyBase64,
    };
    const prepare = (organization?: unknown) =>
      env.backend.handle(
        {
          ...PROTOCOL,
          op: "prepare",
          account,
          params: {
            commandId: `cmd-${String(Math.random()).slice(2)}`,
            command: mintOfferCommand(),
            ...(organization !== undefined ? { organization } : {}),
          },
        },
        { userId: ALICE },
      );
    // A plain (non-organization) prepared operation cannot be approved or rejected through the hook.
    const plain = await prepare();
    expect(plain.status).toBe(200);
    const operation = (plain.body as { result: Record<string, string> }).result;
    const action = await env.backend.handle(
      {
        ...PROTOCOL,
        op: "organizationAction",
        account,
        params: {
          action: "approve",
          operationId: operation["operationId"],
          requestId: operation["requestId"],
          bindingToken: operation["bindingToken"],
        },
      },
      { userId: ALICE },
    );
    expect(action.body).toMatchObject({
      error: { code: -32602, data: { submitted: false } },
    });
    // A lifetime above the backend's maximum is a parameter error.
    expect((await prepare({ ttlMs: 25 * HOUR })).body).toMatchObject({
      error: { code: -32602 },
    });
    expect((await prepare({ ttlMs: HOUR, extra: 1 })).body).toMatchObject({
      error: { code: -32602 },
    });

    const plainBackend = await createCantonPrivyCip103Backend<Auth>({
      audience: AUDIENCE,
      secret: SECRET,
      now: env.now,
      ledger: env.ledger,
      resolveAccount: async (_auth, claimed) => claimed,
      authorizeCommand: () => true,
      synchronizerId: SYNCHRONIZER,
    });
    expect(
      (
        await plainBackend.handle(
          {
            ...PROTOCOL,
            op: "organizationAction",
            account,
            params: {},
          },
          { userId: ALICE },
        )
      ).body,
    ).toMatchObject({ error: { code: -32601 } });
  });

  it("needs an explicit replay store with organization: unsigned outcomes rest on its claim", async () => {
    const env = await setup();
    await expect(
      createCantonPrivyCip103Backend<Auth>({
        audience: AUDIENCE,
        secret: SECRET,
        ledger: env.ledger,
        resolveAccount: async (_auth, claimed) => claimed,
        synchronizerId: SYNCHRONIZER,
        organization: { authorizeActor: () => true },
      }),
    ).rejects.toThrowError(/organization needs replayStore/u);
  });

  it("refuses an invalid organization option at construction", async () => {
    const env = await setup();
    for (const organization of [
      { authorizeActor: "yes" },
      { authorizeActor: () => true, maxTtlMs: 25 * HOUR },
      { authorizeActor: () => true, maxTtlMs: 60_000 },
      { authorizeActor: () => true, extra: true },
    ]) {
      await expect(
        createCantonPrivyCip103Backend<Auth>({
          audience: AUDIENCE,
          secret: SECRET,
          ledger: env.ledger,
          resolveAccount: async (_auth, claimed) => claimed,
          synchronizerId: SYNCHRONIZER,
          organization: organization as never,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
  });
});

describe("organization wallets under the backend's prepared-transaction and topology checks", () => {
  const OTHER_PARTY = `other::1220${"ab".repeat(32)}`;

  it("proposes only the backend-recomputed hash: a participant's wrong hash or another party's transaction is refused before the policy and the intent", async () => {
    for (const tamper of ["hash", "actAs", "commandId"] as const) {
      const env = await setup();
      const original = env.ledger.prepareSubmission.getMockImplementation()!;
      env.ledger.prepareSubmission.mockImplementationOnce(async (input) => {
        if (tamper === "actAs") {
          return original({ ...input, partyId: OTHER_PARTY });
        }
        if (tamper === "commandId") {
          return original({ ...input, commandId: "another-command" });
        }
        const prepared = await original(input);
        return {
          ...prepared,
          preparedTransactionHashHex: "00".repeat(32),
        };
      });
      await expect(
        proposeCantonPrivyOrganizationTransaction({
          ...env.base(ALICE),
          ttlMs: HOUR,
          command: mintOfferCommand(),
        }),
        tamper,
      ).rejects.toMatchObject({ code: -32603, data: { submitted: false } });
      expect(env.policy.authorize, tamper).not.toHaveBeenCalled();
      expect(
        env.privy.adapter.createRawSignIntent,
        tamper,
      ).not.toHaveBeenCalled();
      expect(
        env.ledger.executeSubmissionAndWait,
        tamper,
      ).not.toHaveBeenCalled();
    }
  });

  it("proposes over exactly the participant's transaction hash, recomputed, and executes exactly those bytes", async () => {
    const env = await setup({ appKeyMember: false });
    const status = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      command: mintOfferCommand(),
    });
    const prepared = await env.ledger.prepareSubmission.mock.results[0]?.value;
    expect(status.ticket.prepared.payloadHex).toBe(
      prepared.preparedTransactionHashHex,
    );
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenCalledWith(
      expect.objectContaining({
        payloadHex: prepared.preparedTransactionHashHex,
      }),
    );
  });

  it("signs a synchronous quorum transaction only after the backend's checks: a wrong hash never reaches the policy or Privy", async () => {
    const env = await setup();
    const original = env.ledger.prepareSubmission.getMockImplementation()!;
    env.ledger.prepareSubmission.mockImplementationOnce(async (input) => ({
      ...(await original(input)),
      preparedTransactionHashHex: "11".repeat(32),
    }));
    const provider = await createCantonPrivyCip103Provider({
      ...env.base(ALICE),
      networkId: "canton:devnet",
      approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
    });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "sync-tampered" },
      }),
    ).rejects.toMatchObject({
      code: -32000,
      data: { backendCode: -32603, submitted: false },
    });
    expect(env.policy.authorize).not.toHaveBeenCalled();
    expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("onboards a quorum wallet's party only through the recomputed topology multi-hash: a wrong hash or a foreign participant is refused before the policy and Privy", async () => {
    for (const tamper of ["multiHash", "participant"] as const) {
      const env = await setup();
      env.partyLedger.findParty.mockResolvedValue({ exists: false });
      const original =
        env.partyLedger.generateTopology.getMockImplementation()!;
      if (tamper === "multiHash") {
        env.partyLedger.generateTopology.mockImplementationOnce(
          async (input) => ({
            ...(await original(input)),
            multiHashHex: "22".repeat(34),
          }),
        );
      } else {
        env.partyLedger.participantId.mockResolvedValue(
          `participant2::1220${"cd".repeat(32)}`,
        );
      }
      await expect(
        onboardCantonPrivyParty({
          ...env.base(ALICE),
          allowCreate: false,
          partyHint: "acme",
          requestId: `onboard-${tamper}`,
          approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
        }),
        tamper,
      ).rejects.toMatchObject({ code: -32603 });
      expect(env.policy.authorize, tamper).not.toHaveBeenCalled();
      expect(env.privy.adapter.rawSign, tamper).not.toHaveBeenCalled();
      expect(env.partyLedger.allocate, tamper).not.toHaveBeenCalled();
    }
  });

  it("requires a valid partyHint to onboard a quorum wallet, before Privy is asked", async () => {
    const env = await setup();
    for (const partyHint of [
      undefined,
      "",
      "  ",
      "a::b",
      "trésor",
      "acme:",
      "x".repeat(186),
    ]) {
      await expect(
        onboardCantonPrivyParty({
          ...env.base(ALICE),
          allowCreate: true,
          ...(partyHint !== undefined ? { partyHint } : {}),
          approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
        } as Parameters<typeof onboardCantonPrivyParty<Auth>>[0]),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(env.privy.adapter.createKeyQuorumWallet).not.toHaveBeenCalled();
  });

  it("looks the quorum wallet up by its one derived external ID and creates it without an SDK chainType", async () => {
    const env = await setup();
    env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
    await onboardCantonPrivyParty({
      ...env.base(ALICE),
      allowCreate: true,
      partyHint: "acme",
      approvals: { users: [{ userId: ALICE, jwt: JWTS[ALICE] as string }] },
    });
    const externalId = deriveCantonPrivyStableId("canton_privy", [
      "devnet/org/acme",
    ]);
    expect(env.privy.adapter.findWalletByExternalId).toHaveBeenCalledWith(
      expect.objectContaining({ externalId }),
    );
    const created = env.privy.adapter.createKeyQuorumWallet.mock.calls[0]?.[0];
    expect(created).toMatchObject({ externalId, ownerKeyQuorumId: "kq-acme" });
    expect(created).not.toHaveProperty("chainType");
  });

  it("under hashing scheme V3, sends the proposal's expiry as maxRecordTime and clamps it to the transaction's own", async () => {
    const env = await setup({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    const status = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: 4 * HOUR,
      command: mintOfferCommand(),
    });
    expect(env.ledger.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
        maxRecordTime: new Date(NOW + 4 * HOUR).toISOString(),
      }),
    );
    expect(status.ticket.prepared.expiresAt).toBe(
      new Date(NOW + 4 * HOUR).toISOString(),
    );

    // A participant that sets an earlier maxRecordTime shortens the proposal to it.
    const original = env.ledger.prepareSubmission.getMockImplementation()!;
    env.ledger.prepareSubmission.mockImplementationOnce(async (input) =>
      original({
        ...input,
        maxRecordTime: new Date(NOW + HOUR).toISOString(),
      } as typeof input),
    );
    const clamped = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: 4 * HOUR,
      command: mintOfferCommand("00d2"),
    });
    expect(clamped.ticket.prepared.expiresAt).toBe(
      new Date(NOW + HOUR).toISOString(),
    );
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenLastCalledWith(
      expect.objectContaining({
        expiresAt: new Date(NOW + HOUR).toISOString(),
      }),
    );
  });
});
