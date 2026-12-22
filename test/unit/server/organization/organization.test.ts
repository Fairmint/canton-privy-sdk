/**
 * Organization wallets: a Privy `canton` wallet owned by a key quorum. Privy is a fake here (no live credentials): it
 * runs raw-sign intents through pending, executed (with the wallet's signature), rejected and expired, counting the
 * members' approvals as its API does.
 */
import type {
  ManagedWalletConfig,
  ServerWalletConfig,
} from "../../../../src/server/managed/types.js";
import {
  resolveManagedWallet,
  validateManagedSpec,
} from "../../../../src/server/managed/wallet.js";
import { describe, expect, it, vi } from "vitest";

import {
  PROTOCOL_VERSION,
  CantonProviderError,
  CantonPrivyError,
  deriveCantonPrivyStableId,
  type Cip103Account,
  type Cip103Command,
  MAX_COMMANDS_PER_SUBMISSION,
} from "../../../../src/index.js";
import {
  createInMemoryCantonPrivyReplayStore,
  tokenStandardPolicy,
  type CantonPrivyAccount,
  type CantonPrivyCommandCheckInput,
  type CantonPrivyCommandPolicy,
  type CantonPrivyOrganizationTransactionTicket,
  type PrivyKeyQuorumOwner,
  type CantonPrivyServerWalletAdapter,
  type PrivyServerWalletRecord,
} from "../../../../src/server.js";
import {
  approveCantonPrivyOrganizationTransaction,
  rejectCantonPrivyOrganizationTransaction,
  resumeCantonPrivyOrganizationTransaction,
} from "../../../../src/server/organization/transaction.js";
import { createCantonPrivyProvider } from "../../../../src/server/managed/provider.js";
import { createCantonPrivyOrganizationWallet } from "../../../../src/server/organization/wallet.js";
import { onboardCantonPrivyParty } from "../../../../src/server/managed/onboarding.js";
import { proposeCantonPrivyOrganizationParty } from "../../../../src/server/organization/party.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  createAuthorizationKey,
  createEd25519Key,
  createManagedAdapter,
  managedWallet,
  backendFor,
  decide,
  NETWORK_ID,
  type TestHashingScheme,
} from "../../../support/index.js";
import { createCantonPrivyOperationIssuer } from "../../../../src/internal/issuer.js";
import {
  ALICE,
  BOB,
  CAROL,
  HOUR,
  JWTS,
  MALLORY,
  NOW,
  setup,
  appCommand,
  APP_TEMPLATE,
  type Auth,
  proposeOrganizationTransaction,
} from "../../../support/privy-organization.js";
import { RPC_PROTOCOL } from "../../../../src/core/wire.js";
import { bytesToBase64 } from "../../../../src/core/encoding.js";
import { DEDUPLICATION_MARGIN_MS } from "../../../../src/server/backend/options.js";
import { LedgerNotSentError } from "../../../../src/server/ledger/transport.js";

const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const TRANSFER_FACTORY =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory";

function mintOfferCommand(
  contractId = "00d100000000000000000000000000000000000000000000000000000000000000",
): Cip103Command {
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

/** The wallet checks every organization call runs before anything else: the spec, then Privy's wallet. */
async function resolveWallet(wallet: ManagedWalletConfig) {
  return resolveManagedWallet(validateManagedSpec(wallet), {
    allowCreate: false,
  });
}

describe("organization wallet checks", () => {
  it("accepts the wallet only when Privy's owner quorum matches exactly", async () => {
    const env = await setup();
    const provider = () => resolveWallet(env.wallet);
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
      ["no app key", { ...env.quorum, authorizationPublicKeysDer: [] }],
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
      resolveWallet({ ...env.wallet, additionalSignerIds: ["kq-delegate"] }),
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
        publicKeyDer: env.key.publicKeyDer,
        ownerAuthorizationPublicKeyDer: env.appKey.publicKeyDer,
        additionalSignerIds: [],
        policyIds: ["policy-1"],
      }),
    );
    await expect(resolveWallet(env.wallet)).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
    });

    const single = await setup();
    const { keyQuorum: _keyQuorum, ...singleKeyWallet } = single.wallet;
    await expect(resolveWallet(singleKeyWallet)).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
    });
  });

  it("refuses an invalid quorum config before Privy is asked", async () => {
    const env = await setup();
    for (const keyQuorum of [
      { ...env.quorum, threshold: 0 },
      { ...env.quorum, threshold: 5 },
      { ...env.quorum, userIds: [ALICE, ALICE] },
      { ...env.quorum, authorizationPublicKeysDer: ["not-a-key"] },
      { ...env.quorum, extra: true },
    ]) {
      await expect(
        resolveWallet({
          ...env.wallet,
          keyQuorum: keyQuorum as PrivyKeyQuorumOwner,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
  });

  it("refuses a missing authorization key on a quorum wallet as AUTHORIZATION_KEY_UNAVAILABLE, never a TypeError", async () => {
    const env = await setup();
    // No key configured and none from the adapter, a malformed key configured, an adapter naming a malformed key, and
    // an adapter whose key cannot be read.
    const { appAuthorizationKey: _appKey, ...keyless } = env.privy.adapter;
    const { authorizationKey: _key, ...unkeyed } = env.wallet;
    for (const wallet of [
      { ...unkeyed, privy: keyless },
      { ...env.wallet, authorizationKey: "not-a-key" as never },
      {
        ...unkeyed,
        privy: {
          ...env.privy.adapter,
          appAuthorizationKey: async () => "not-a-key" as never,
        },
      },
      {
        ...unkeyed,
        privy: {
          ...env.privy.adapter,
          appAuthorizationKey: async () => {
            throw new Error("kms://secret-handle");
          },
        },
      },
    ]) {
      const refused = resolveWallet(wallet).catch((error: unknown) => error);
      await expect(refused).resolves.toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
      });
      expect(JSON.stringify(await refused)).not.toContain("secret-handle");
      expect(((await refused) as Error).message).not.toContain("secret-handle");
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
  const create = (
    env: Awaited<ReturnType<typeof setup>>,
    wallet: ServerWalletConfig = env.wallet,
    signal?: AbortSignal,
  ) =>
    createCantonPrivyOrganizationWallet({
      wallet,
      ...(signal ? { signal } : {}),
    });
  /** The backend was never asked anything: wallet creation is the app's decision, before any party exists. */
  const expectBackendUntouched = (
    env: Awaited<ReturnType<typeof setup>>,
    label?: string,
  ) => {
    expect(env.resolveAccount, label).not.toHaveBeenCalled();
    expect(env.authorizeActor, label).not.toHaveBeenCalled();
    expect(env.partyLedger.findParty, label).not.toHaveBeenCalled();
    expect(env.policy.authorize, label).not.toHaveBeenCalled();
    expect(env.privy.adapter.rawSign, label).not.toHaveBeenCalled();
  };

  it("creates a missing organization wallet owned by the quorum, with its signers and policies, then the wallet checks find it", async () => {
    const env = await setup();
    env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
    env.privy.setAdditionalSigners(["kq-delegate"]);
    const wallet = { ...env.wallet, additionalSignerIds: ["kq-delegate"] };
    const created = await create(env, wallet);
    expect(created).toEqual({
      walletId: "org-wallet",
      publicKeyDer: expect.any(String),
      publicKeyFingerprint: env.key.fingerprint,
    });
    // The key in the SDK's canonical form, the one every party result carries.
    expect(Buffer.from(created.publicKeyDer, "base64").subarray(-32)).toEqual(
      Buffer.from(env.key.publicKeyDer, "base64"),
    );
    expect(env.privy.adapter.createKeyQuorumWallet).toHaveBeenCalledTimes(1);
    expect(env.privy.adapter.createKeyQuorumWallet).toHaveBeenCalledWith(
      expect.objectContaining({
        externalId: deriveCantonPrivyStableId("canton_privy", [
          "devnet/org/acme",
        ]),
        displayName: "Acme treasury",
        ownerKeyQuorumId: "kq-acme",
        additionalSignerIds: ["kq-delegate"],
        policyIds: ["policy-1"],
        idempotencyKey: expect.any(String),
      }),
    );
    expect(env.privy.adapter.createWallet).not.toHaveBeenCalled();
    expectBackendUntouched(env);

    await expect(resolveWallet(wallet)).resolves.toMatchObject({
      wallet: { walletId: "org-wallet" },
    });
    expect(env.privy.adapter.createKeyQuorumWallet).toHaveBeenCalledTimes(1);
  });

  it("finds the wallet on a repeat, and creates with the same idempotency key after a lost answer", async () => {
    const env = await setup();
    // A repeat after the wallet exists finds it: nothing is created.
    await expect(create(env)).resolves.toMatchObject({
      walletId: "org-wallet",
    });
    expect(env.privy.adapter.createKeyQuorumWallet).not.toHaveBeenCalled();

    // The create's answer is lost (Privy may have created it): the retry carries the same idempotency key.
    env.privy.adapter.findWalletByExternalId
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce(null);
    env.privy.adapter.createKeyQuorumWallet.mockRejectedValueOnce(
      new Error("socket hang up"),
    );
    await expect(create(env)).rejects.toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      retryable: true,
    });
    await expect(create(env)).resolves.toMatchObject({
      walletId: "org-wallet",
    });
    const [first, second] =
      env.privy.adapter.createKeyQuorumWallet.mock.calls.map(
        ([input]) => input.idempotencyKey,
      );
    expect(first).toEqual(expect.any(String));
    expect(second).toBe(first);
    expectBackendUntouched(env);
  });

  it("ends on cancellation when the wallet adapter ignores the signal and never answers", async () => {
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
        create(env, env.wallet, controller.signal).catch(
          (caught: unknown) => caught,
        ),
        new Promise((resolve) => setTimeout(() => resolve("hung"), 500)),
      ]);
      expect(outcome, stalled).toMatchObject({ code: "SIGNING_ABORTED" });
      expectBackendUntouched(env, stalled);
    }
  });

  it("refuses a found or created organization wallet whose metadata differs", async () => {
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
          ownerAuthorizationPublicKeyDer: appKeyDer,
        }),
        "WALLET_OWNERSHIP_MISMATCH",
      ],
      [
        "other policies",
        () => ({ policyIds: ["policy-2"] }),
        "WALLET_POLICY_MISMATCH",
      ],
    ];
    for (const found of [false, true]) {
      for (const [label, change, code] of variants) {
        const env = await setup();
        const answer = (externalId: string) => {
          const quorum = { ...env.quorum };
          const base = {
            walletId: "org-wallet",
            externalId,
            address: env.key.address,
            publicKeyDer: env.key.publicKeyDer,
            ownerKeyQuorum: quorum,
            additionalSignerIds: [],
            policyIds: ["policy-1"],
            ...change(quorum, env.appKey.publicKeyDer),
          };
          // A field the variant sets to undefined is absent from Privy's answer.
          return Object.fromEntries(
            Object.entries(base).filter(([, value]) => value !== undefined),
          ) as unknown as PrivyServerWalletRecord;
        };
        if (found) {
          env.privy.adapter.findWalletByExternalId.mockImplementationOnce(
            async ({ externalId }) => answer(externalId),
          );
        } else {
          env.privy.adapter.findWalletByExternalId.mockResolvedValueOnce(null);
          env.privy.adapter.createKeyQuorumWallet.mockImplementationOnce(
            async (input) => answer(input.externalId),
          );
        }
        const at = `${label} (${found ? "found" : "created"})`;
        await expect(create(env), at).rejects.toMatchObject({ code });
        expect(
          env.privy.adapter.createKeyQuorumWallet,
          at,
        ).toHaveBeenCalledTimes(found ? 0 : 1);
        expectBackendUntouched(env, at);
      }
    }
  });

  it("refuses a wallet without keyQuorum, or an adapter without createKeyQuorumWallet, before Privy is asked", async () => {
    const env = await setup();
    const { keyQuorum: _keyQuorum, ...singleKeyWallet } = env.wallet;
    await expect(create(env, singleKeyWallet)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    const { createKeyQuorumWallet: _create, ...adapter } = env.privy.adapter;
    await expect(
      create(env, { ...env.wallet, privy: adapter }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("createKeyQuorumWallet"),
    });
    await expect(
      create(env, { ...env.wallet, kind: "user" } as never),
    ).rejects.toMatchObject({ code: "WALLET_KIND_UNSUPPORTED" });
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(env.privy.adapter.createKeyQuorumWallet).not.toHaveBeenCalled();
    expect(env.privy.adapter.createWallet).not.toHaveBeenCalled();
  });

  it("refuses a key-quorum wallet in the server wallet's onboarding and provider, before Privy is asked", async () => {
    const env = await setup();
    for (const allowCreate of [true, false]) {
      await expect(
        onboardCantonPrivyParty({
          ...env.base(ALICE),
          allowCreate,
          partyHint: "acme",
          requestId: "onboard-acme",
        }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringContaining("server.organization"),
      });
    }
    await expect(
      createCantonPrivyProvider({
        ...env.base(ALICE),
        networkId: "canton:devnet",
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("server.organization"),
    });
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(env.privy.adapter.createKeyQuorumWallet).not.toHaveBeenCalled();
    expectBackendUntouched(env);
  });
});

describe("a server wallet's onboarding", () => {
  type Sent = {
    readonly op: string;
    readonly params: Readonly<Record<string, unknown>>;
  };
  const sentTo = (handle: {
    mock: { calls: readonly (readonly unknown[])[] };
  }) => handle.mock.calls.map(([body]) => body as Sent);

  it("marks nothing an organization's and asks no actor", async () => {
    const env = await setup();
    const key = await createEd25519Key("solo");
    const authorizationKey = await createAuthorizationKey();
    const wallet = managedWallet(
      authorizationKey,
      createManagedAdapter(key, authorizationKey),
    );
    const handle = vi.spyOn(env.backend, "handle");
    await expect(
      onboardCantonPrivyParty({
        wallet,
        allowCreate: true,
        audience: AUDIENCE,
        backend: env.backend,
        auth: { userId: ALICE },
        partyHint: "solo",
        now: env.now,
      }),
    ).resolves.toMatchObject({ outcome: "created" });
    const sent = sentTo(handle);
    expect(sent.map(({ op }) => op)).toEqual([
      "findParty",
      "prepareParty",
      "allocateParty",
    ]);
    for (const { params } of sent)
      expect(params).not.toHaveProperty("organization");
    expect(env.authorizeActor).not.toHaveBeenCalled();
  });
});

describe("organization party lookups are gated by resolveAccount alone", () => {
  it("asks no actor when the party already exists", async () => {
    const env = await setup();
    env.partyLedger.parties.add(env.partyId);
    await expect(
      proposeCantonPrivyOrganizationParty({
        ...env.partyBase(ALICE),
        partyHint: "acme",
        ttlMs: HOUR,
      }),
    ).resolves.toMatchObject({ status: "allocated", outcome: "recovered" });
    expect(env.authorizeActor).not.toHaveBeenCalled();
    expect(env.resolveAccount.mock.calls.map((call) => call[2])).toEqual([
      "findParty",
    ]);
  });

  it("stops a proposal when resolveAccount refuses its lookup, before the party policy and the intent", async () => {
    const env = await setup({
      resolveAccount: async (_auth, claimed, op) =>
        op === "findParty" ? null : claimed,
    });
    await expect(
      proposeCantonPrivyOrganizationParty({
        ...env.partyBase(ALICE),
        partyHint: "acme",
        ttlMs: HOUR,
      }),
    ).rejects.toMatchObject({ code: 4100, data: { submitted: false } });
    expect(env.authorizeActor).not.toHaveBeenCalled();
    expect(env.authorizeParty).not.toHaveBeenCalled();
    expect(env.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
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
    const env = await setup();
    const key = await createEd25519Key("solo");
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey);
    const base = {
      audience: AUDIENCE,
      backend: env.backend,
      auth: { userId: ALICE },
      now: env.now,
    };
    const { partyId } = await onboardCantonPrivyParty({
      ...base,
      wallet: managedWallet(authorizationKey, adapter),
      allowCreate: true,
      partyHint: "solo",
    });
    const controller = new AbortController();
    let aborted = false;
    // A plain function, not a mock: a mock tracks the promise it returns and so would handle its rejection itself.
    const rawSign: CantonPrivyServerWalletAdapter["rawSign"] = (request) => {
      controller.abort();
      aborted = request.signal?.aborted === true;
      return new Promise((_, reject) =>
        setTimeout(() => reject(new Error("late rawSign failure")), 0),
      );
    };
    const provider = await createCantonPrivyProvider({
      ...base,
      wallet: managedWallet(authorizationKey, { ...adapter, rawSign }),
      partyId,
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
      proposeOrganizationTransaction({
        ...env.base(ALICE, backend),
        ttlMs: HOUR,
        commands: [mintOfferCommand()],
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
    const status = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs,
      commands: [mintOfferCommand()],
      commandId: "org-accept-1",
    });
    expect(status.status).toBe("pending");
    // Stored by the app (JSON) and read back on another instance.
    return JSON.parse(
      JSON.stringify(status.ticket),
    ) as CantonPrivyOrganizationTransactionTicket;
  }

  it("refuses an approval from a non-member or with a malformed token before Privy is asked, never quoting the token", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    const secret = "not a token, a secret";
    for (const approval of [
      { userId: MALLORY, jwt: JWTS[MALLORY] as string },
      { userId: "", jwt: JWTS[ALICE] as string },
      { userId: ALICE, jwt: secret },
      { userId: ALICE, jwt: "" },
    ]) {
      const error = await approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket,
        approval,
      }).catch((caught: unknown) => caught);
      expect(error, approval.userId).toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
      expect(JSON.stringify(error)).not.toContain(secret);
      expect((error as Error).message).not.toContain(secret);
    }
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    // A member named without `did:privy:` is the same member.
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket,
        approval: {
          userId: ALICE.replace(/^did:privy:/u, ""),
          jwt: JWTS[ALICE] as string,
        },
      }),
    ).resolves.toMatchObject({ status: "pending" });
  });

  it("refuses a member relaying another member's token under their own userId, before the actor hook or Privy is asked", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    env.authorizeActor.mockClear();
    const refused: unknown = await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket,
      // Alice names herself, with Carol's token: Privy would count Carol.
      approval: { userId: ALICE, jwt: JWTS[CAROL] as string },
    }).catch((error: unknown) => error);
    expect(refused).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    const text = JSON.stringify(refused) + String(refused);
    expect(text).not.toContain(JWTS[CAROL]);
    expect(env.privy.adapter.verifyUserJwt).toHaveBeenCalledWith(
      expect.objectContaining({ jwt: JWTS[CAROL] }),
    );
    expect(env.authorizeActor).not.toHaveBeenCalled();
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses the concurrent race: two approvals naming Alice, the second with Bob's token, count only Alice", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    // Both read the intent with Alice unsigned before either is counted (the race the unsigned check cannot close):
    // Alice's authorize waits for Bob's to arrive (or 50 ms, when it never does), and Bob's waits for Alice's to finish.
    // Without the token's binding, Bob's answer then shows Alice's signed_at and the 2-of-3 threshold is met.
    const original = env.privy.adapter.authorizeIntent.getMockImplementation()!;
    let bobArrived!: () => void;
    const bobArrives = new Promise<void>((resolve) => (bobArrived = resolve));
    let aliceCounted!: () => void;
    const aliceDone = new Promise<void>((resolve) => (aliceCounted = resolve));
    env.privy.adapter.authorizeIntent.mockImplementation(async (request) => {
      if (request.userJwt === JWTS[BOB]) {
        bobArrived();
        await aliceDone;
        return original(request);
      }
      await Promise.race([
        bobArrives,
        new Promise((resolve) => setTimeout(resolve, 50)),
      ]);
      try {
        return await original(request);
      } finally {
        aliceCounted();
      }
    });
    const [mine, relayed] = await Promise.allSettled([
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket,
        approval: { userId: ALICE, jwt: JWTS[BOB] as string },
      }),
    ]);
    expect(mine).toMatchObject({
      status: "fulfilled",
      value: { status: "pending" },
    });
    expect(relayed).toMatchObject({
      status: "rejected",
      reason: { code: "INVALID_SIGNING_REQUEST", outcome: "not-submitted" },
    });
    // Bob's token never reached Privy: only Alice's approval was counted, and the 2-of-3 threshold is not met.
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(1);
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledWith(
      expect.objectContaining({ userJwt: JWTS[ALICE] }),
    );
    expect(
      env.privy.adapter.authorizeIntent.mock.calls.some(
        ([request]) => request.userJwt === JWTS[BOB],
      ),
    ).toBe(false);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("binds a token to its member with or without did:privy:, and refuses a token the verifier does not accept", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    // Privy's verifier names Alice without the prefix; the approval names her without it too: both match canonically.
    env.privy.adapter.verifyUserJwt.mockResolvedValueOnce({ userId: "alice" });
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket,
        approval: { userId: "alice", jwt: JWTS[ALICE] as string },
      }),
    ).resolves.toMatchObject({ status: "pending" });
    // The hook sees her ID without did:privy:, though the app declares it with the prefix.
    expect(env.authorizeActor).toHaveBeenLastCalledWith(
      expect.objectContaining({
        action: "approve",
        approver: { kind: "user", userId: "alice", credential: "token" },
      }),
    );
    // A verifier that refuses (an expired or foreign token): refused, never relayed, the verifier's error not quoted.
    const counted = env.privy.adapter.authorizeIntent.mock.calls.length;
    env.privy.adapter.verifyUserJwt.mockRejectedValueOnce(
      new Error(`bad token ${JWTS[BOB]}`),
    );
    const refused: unknown = await approveCantonPrivyOrganizationTransaction({
      ...env.base(BOB),
      ticket,
      approval: { userId: "bob", jwt: JWTS[BOB] as string },
    }).catch((error: unknown) => error);
    expect(refused).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect((refused as Error).cause).toBeUndefined();
    expect(JSON.stringify(refused) + String(refused)).not.toContain(JWTS[BOB]);
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(counted);
    // Bob's own token, named without the prefix: counted, and the threshold met.
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(BOB),
        ticket,
        approval: { userId: "bob", jwt: JWTS[BOB] as string },
      }),
    ).resolves.toMatchObject({ status: "executed" });
  });

  it("refuses a token approval when the adapter cannot verify tokens", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    const verify = env.privy.adapter.verifyUserJwt;
    (env.privy.adapter as { verifyUserJwt?: unknown }).verifyUserJwt =
      undefined;
    try {
      await expect(
        approveCantonPrivyOrganizationTransaction({
          ...env.base(ALICE),
          ticket,
          approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
        }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        outcome: "not-submitted",
      });
    } finally {
      (env.privy.adapter as { verifyUserJwt?: unknown }).verifyUserJwt = verify;
    }
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });

  it("refuses a second approval by a member who already approved, before Privy counts it", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).resolves.toMatchObject({ status: "pending" });
    const counted = env.privy.adapter.authorizeIntent.mock.calls.length;
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(ALICE),
        ticket,
        approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
      }),
    ).rejects.toMatchObject({
      code: "STATE_CONFLICT",
      outcome: "not-submitted",
    });
    expect(env.privy.adapter.authorizeIntent).toHaveBeenCalledTimes(counted);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("proposes, waits, and executes once two of three members approved, resumed on another instance", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env);
    expect(env.policy.authorize).toHaveBeenCalledTimes(1);
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenCalledWith(
      expect.objectContaining({
        walletId: "org-wallet",
        payloadHex: ticket.prepared.payloadHex,
        expiresAtMs: NOW + 4 * HOUR,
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
      deduplicationPeriodMs: 4 * HOUR + DEDUPLICATION_MARGIN_MS,
    });
    expect(
      env.authorizeActor.mock.calls.map(([call]) => [
        call.action,
        call.caller.userId,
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
    }).catch((caught: unknown) => caught)) as CantonProviderError;
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    expect(error).toBeInstanceOf(CantonProviderError);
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
    }).catch((caught: unknown) => caught)) as CantonProviderError;
    expect(error).toBeInstanceOf(CantonProviderError);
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
      expiresAtMs: Date.parse(ticket.prepared.expiresAt),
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
      )) as CantonProviderError;
      expect(error).toBeInstanceOf(CantonProviderError);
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
      expiresAtMs: Date.parse(closed.prepared.expiresAt),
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
    }).catch((caught: unknown) => caught)) as CantonProviderError;
    expect(late).toBeInstanceOf(CantonProviderError);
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
      )) as CantonProviderError;
      expect(error).toBeInstanceOf(CantonProviderError);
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
    const status = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      commands: [mintOfferCommand()],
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
      proposeOrganizationTransaction({
        ...env.base(MALLORY),
        ttlMs: HOUR,
        commands: [mintOfferCommand()],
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
        proposeOrganizationTransaction({
          ...env.base(ALICE),
          ttlMs: HOUR,
          commands: [mintOfferCommand()],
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
    const second = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      commands: [
        mintOfferCommand(
          "00d200000000000000000000000000000000000000000000000000000000000000",
        ),
      ],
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
    const second = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      commands: [
        mintOfferCommand(
          "00d200000000000000000000000000000000000000000000000000000000000000",
        ),
      ],
      commandId: "org-accept-2",
    });
    // The first ticket's binding token, operation and request IDs, with the second's intent and both payload encodings.
    const swapped: CantonPrivyOrganizationTransactionTicket = {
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
    const third = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      commands: [
        mintOfferCommand(
          "00d300000000000000000000000000000000000000000000000000000000000000",
        ),
      ],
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
        expiresAtMs: Date.parse(ticket.prepared.expiresAt),
        idempotencyKey: "duplicate",
      });
      // The ticket's own intent is rejected, which closes the operation.
      await rejectCantonPrivyOrganizationTransaction({
        ...env.base(BOB),
        ticket,
      });
      const other = { ...ticket, intentId: duplicate.intentId };
      // Both run at once, and both are settled before anything is asserted: a rejection of either is always handled,
      // whichever finishes first.
      const [resumed, approved] = await Promise.allSettled([
        resumeCantonPrivyOrganizationTransaction({
          ...env.base("job"),
          ticket: other,
        }),
        approveCantonPrivyOrganizationTransaction({
          ...env.base(ALICE),
          ticket: other,
          approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
        }),
      ]);
      if (readable) {
        expect(resumed).toMatchObject({
          status: "rejected",
          reason: {
            code: -32002,
            message:
              "This operation was already closed or submitted; its outcome is unknown.",
          },
        });
        expect(approved).toMatchObject({
          status: "rejected",
          reason: { code: -32002 },
        });
        expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
      } else {
        expect(resumed).toMatchObject({
          status: "fulfilled",
          value: { status: "pending" },
        });
        expect(approved).toMatchObject({
          status: "fulfilled",
          value: { status: "pending" },
        });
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
      proposeOrganizationTransaction({
        ...env.base(ALICE),
        ttlMs: HOUR,
        commands: [
          mintOfferCommand(
            "00d900000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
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
        expiresAtMs: Date.parse(ticket.prepared.expiresAt),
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
      }).catch((caught: unknown) => caught)) as CantonProviderError;
      expect(error).toBeInstanceOf(CantonProviderError);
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
      expiresAtMs: Date.parse(ticket.prepared.expiresAt),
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
      }).catch((caught: unknown) => caught)) as CantonProviderError;
      expect(error).toBeInstanceOf(CantonProviderError);
      expect(error.code).toBe(-32002);
    }
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("never closes a live operation because of a ticket's tampered expiresAt", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await propose(env, HOUR);
    env.advance(10 * 60_000);
    // Still pending at Privy and live for 50 minutes; the ticket claims it expired 5 minutes after issuance.
    const tampered: CantonPrivyOrganizationTransactionTicket = {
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
      publicKeyDer: env.key.publicKeyDer,
    };
    const close = await env.backend.handle(
      {
        protocol: "canton-privy-rpc",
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
          "The prepared operation has not expired and its signers are current, so a pending intent cannot close it.",
        data: { submitted: false },
      },
    });
    // Nor does a close name another hash than the authenticated payload, whatever the intent's status.
    const wrongHash = await env.backend.handle(
      {
        protocol: "canton-privy-rpc",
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
      publicKeyDer: env.key.publicKeyDer,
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
          protocol: "canton-privy-rpc",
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
          .map(([call]) => [
            call.action,
            call.caller.userId,
            "operationId" in call ? call.operationId : undefined,
          ]),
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
    const { ticket: later } = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      commands: [
        mintOfferCommand(
          "00d200000000000000000000000000000000000000000000000000000000000000",
        ),
      ],
      commandId: "org-accept-2",
    });
    env.advance(HOUR + 1);
    const before = env.authorizeActor.mock.calls.length;
    const expired = await env.backend.handle(
      {
        protocol: "canton-privy-rpc",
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
      publicKeyDer: env.key.publicKeyDer,
    };
    // A plain prepare for the organization's party: its binding token carries no organization marker.
    const plain = await env.backend.handle(
      {
        protocol: "canton-privy-rpc",
        version: 1,
        op: "prepare",
        account,
        params: { commandId: "plain-1", commands: [mintOfferCommand()] },
      },
      { userId: ALICE },
    );
    expect(plain.status).toBe(200);
    const prepared = (
      plain.body as {
        result: CantonPrivyOrganizationTransactionTicket["prepared"];
      }
    ).result;
    // Its hash is put to the quorum at Privy, and the members approve it there.
    const intent = await env.privy.adapter.createRawSignIntent!({
      walletId: "org-wallet",
      payloadHex: prepared.payloadHex,
      expiresAtMs: Date.parse(prepared.expiresAt),
      idempotencyKey: "plain-1",
    });
    for (const userId of [ALICE, BOB]) {
      await env.privy.adapter.authorizeIntent!({
        intentId: intent.intentId,
        userJwt: JWTS[userId] as string,
      });
    }
    const ticket: CantonPrivyOrganizationTransactionTicket = {
      version: 1,
      kind: "transaction",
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
    // Under V2, so the backend's own cap is what refuses a slow preparation (under V3 the signed maxRecordTime does).
    const env = await setup({
      commands: decide(() => true),
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    const account = {
      partyId: env.partyId,
      publicKeyDer: env.key.publicKeyDer,
    };
    const party = (digit: string) => `p::1220${digit.repeat(64)}`;
    const transfer = (executeBefore: number): Cip103Command => ({
      ExerciseCommand: {
        templateId: TRANSFER_FACTORY,
        contractId:
          "00fac0000000000000000000000000000000000000000000000000000000000000",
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
            inputHoldingCids: [
              "00c100000000000000000000000000000000000000000000000000000000000000",
            ],
            meta: { values: {} },
          },
          extraArgs: { context: { values: {} }, meta: { values: {} } },
        },
      },
    });
    const prepare = (
      commandId: string,
      command: Cip103Command,
      organization: { readonly ttlMs?: number },
    ) =>
      env.backend.handle(
        {
          protocol: "canton-privy-rpc",
          version: 1,
          op: "prepare",
          account,
          params: { commandId, commands: [command], organization },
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

    // A prepare marked `organization: {}` (no ttlMs) gets the backend's own 5-minute lifetime, still capped.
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
    const slowPrepare = async (
      hashingSchemeVersion: TestHashingScheme | undefined,
    ) => {
      const env = await setup({
        commands: decide(() => true),
        ...(hashingSchemeVersion !== undefined ? { hashingSchemeVersion } : {}),
      });
      const original = env.ledger.prepareSubmission.getMockImplementation()!;
      env.ledger.prepareSubmission.mockImplementationOnce(async (input) => {
        env.advance(2 * HOUR);
        return original(input);
      });
      return env.backend.handle(
        {
          protocol: "canton-privy-rpc",
          version: 1,
          op: "prepare",
          account: {
            partyId: env.partyId,
            publicKeyDer: env.key.publicKeyDer,
          },
          params: {
            commandId: "slow-mint",
            commands: [mintOfferCommand()],
            organization: { ttlMs: 2 * HOUR },
          },
        },
        { userId: ALICE },
      );
    };
    // Under V2 the backend's own check refuses it.
    expect((await slowPrepare("HASHING_SCHEME_VERSION_V2")).body).toMatchObject(
      {
        error: {
          code: -32603,
          message:
            "Preparing the transaction used up its lifetime; nothing was signed.",
          data: { submitted: false },
        },
      },
    );
    // Under V3 (the default) the transaction's signed maxRecordTime has passed, which refuses it first.
    expect((await slowPrepare(undefined)).body).toMatchObject({
      error: {
        code: -32603,
        message:
          "The prepared transaction's maxRecordTime leaves no time to sign; nothing was signed.",
        data: { submitted: false },
      },
    });
  });

  it("bounds the lifetime: by the backend's maximum, and by the command's own executeBefore", async () => {
    const env = await setup({ commands: decide(() => true) });
    await expect(
      proposeOrganizationTransaction({
        ...env.base(ALICE),
        ttlMs: 25 * HOUR,
        commands: [mintOfferCommand()],
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    const party = (digit: string) => `p::1220${digit.repeat(64)}`;
    const transfer: Cip103Command = {
      ExerciseCommand: {
        templateId: TRANSFER_FACTORY,
        contractId:
          "00fac0000000000000000000000000000000000000000000000000000000000000",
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
            inputHoldingCids: [
              "00c100000000000000000000000000000000000000000000000000000000000000",
            ],
            meta: { values: {} },
          },
          extraArgs: { context: { values: {} }, meta: { values: {} } },
        },
      },
    };
    const status = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: 8 * HOUR,
      commands: [transfer],
    });
    expect(status.status === "pending" && status.expiresAtMs).toBe(NOW + HOUR);
  });

  it("expires a transfer's proposal before Splice 0.10.x's 24-hour requestedAt limit, even with a 24-hour ttlMs", async () => {
    const env = await setup({ commands: decide(() => true) });
    const party = (digit: string) => `p::1220${digit.repeat(64)}`;
    const transfer = (requestedAt: number): Cip103Command => ({
      ExerciseCommand: {
        templateId: TRANSFER_FACTORY,
        contractId:
          "00fac0000000000000000000000000000000000000000000000000000000000000",
        choice: "TransferFactory_Transfer",
        choiceArgument: {
          expectedAdmin: party("1"),
          transfer: {
            sender: env.partyId,
            receiver: party("3"),
            amount: "12.5",
            instrumentId: { admin: party("1"), id: "CNTN" },
            requestedAt: new Date(requestedAt).toISOString(),
            executeBefore: new Date(NOW + 2 * 24 * HOUR).toISOString(),
            inputHoldingCids: [
              "00c100000000000000000000000000000000000000000000000000000000000000",
            ],
            meta: { values: {} },
          },
          extraArgs: { context: { values: {} }, meta: { values: {} } },
        },
      },
    });
    // node-sdk's requestedAt is now - 60 s: the window ends 5 minutes before requestedAt turns 24 hours old.
    const status = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: 24 * HOUR,
      commands: [transfer(NOW - 60_000)],
    });
    const limit = NOW - 60_000 + 24 * HOUR - 5 * 60_000;
    expect(status.status === "pending" && status.expiresAtMs).toBe(limit);

    // A requestedAt already inside the margin is refused before anything is issued.
    await expect(
      proposeOrganizationTransaction({
        ...env.base(ALICE),
        ttlMs: 24 * HOUR,
        commandId: "stale-transfer",
        commands: [transfer(NOW - 24 * HOUR + 5 * 60_000)],
      }),
    ).rejects.toMatchObject({
      code: -32602,
      data: { submitted: false },
    });
  });

  it("is refused by a backend without organization support", async () => {
    const env = await setup();
    const plain = await backendFor<Auth>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      now: env.now,
      ledger: env.ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        commands: decide(() => true),
      },
    });
    await expect(
      proposeOrganizationTransaction({
        ...env.base(ALICE, plain),
        ttlMs: HOUR,
        commands: [mintOfferCommand()],
      }),
    ).rejects.toMatchObject({ code: -32602, data: { submitted: false } });
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("needs a wallet with keyQuorum and the intent methods", async () => {
    const env = await setup();
    const { keyQuorum: _keyQuorum, ...singleKeyWallet } = env.wallet;
    await expect(
      proposeOrganizationTransaction({
        ...env.base(ALICE),
        wallet: singleKeyWallet,
        ttlMs: HOUR,
        commands: [mintOfferCommand()],
      }),
    ).rejects.toBeInstanceOf(CantonPrivyError);
    const { createRawSignIntent: _create, ...adapter } = env.privy.adapter;
    await expect(
      proposeOrganizationTransaction({
        ...env.base(ALICE),
        wallet: { ...env.wallet, privy: adapter },
        ttlMs: HOUR,
        commands: [mintOfferCommand()],
      }),
    ).rejects.toThrowError(/createRawSignIntent/u);
  });
});

describe("organization backend", () => {
  const PROTOCOL = { protocol: "canton-privy-rpc", version: 1 } as const;

  it("serves organizationAction only with organization, and only for an organization's operation", async () => {
    const env = await setup();
    const account = {
      partyId: env.partyId,
      publicKeyDer: env.key.publicKeyDer,
    };
    const prepare = (organization?: unknown) =>
      env.backend.handle(
        {
          ...PROTOCOL,
          op: "prepare",
          account,
          params: {
            commandId: `cmd-${String(Math.random()).slice(2)}`,
            commands: [mintOfferCommand()],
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

    const plainBackend = await backendFor<Auth>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      now: env.now,
      ledger: env.ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
        commands: decide(() => true),
      },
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
      backendFor<Auth>({
        networkId: NETWORK_ID,
        audience: AUDIENCE,
        secret: SECRET,
        ledger: env.ledger,
        synchronizerId: SYNCHRONIZER,
        organization: {
          keyQuorum: env.keyQuorum,
        },
        policy: {
          writes: () => true,
          account: async (_auth, claimed) => claimed,
          organization: {
            actor: () => true,
          },
        },
      }),
    ).rejects.toThrowError(/organization needs replayStore/u);
  });

  it("refuses an invalid organization option at construction", async () => {
    const env = await setup();
    const server = (
      organization: unknown,
      organizationPolicy: unknown = { actor: () => true },
    ) =>
      backendFor<Auth>({
        networkId: NETWORK_ID,
        audience: AUDIENCE,
        secret: SECRET,
        replayStore: createInMemoryCantonPrivyReplayStore(),
        ledger: env.ledger,
        synchronizerId: SYNCHRONIZER,
        organization: organization as never,
        policy: {
          writes: () => true,
          account: async (_auth, claimed) => claimed,
          organization: organizationPolicy as never,
        },
      });
    for (const organization of [
      // The app's declaration of the signers is required: the backend's own check of whose approval executes.
      {},
      { keyQuorum: env.quorum },
      { keyQuorum: env.keyQuorum, maxTtlMs: 25 * HOUR },
      { keyQuorum: env.keyQuorum, maxTtlMs: 60_000 },
      { keyQuorum: env.keyQuorum, extra: true },
      // Who may act moved to the policy: the organization option no longer takes it.
      { keyQuorum: env.keyQuorum, authorizeActor: () => true },
    ]) {
      await expect(server(organization)).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
    // policy.organization.actor is required with organization.
    for (const organizationPolicy of [{}, { actor: "yes" }]) {
      await expect(
        server({ keyQuorum: env.keyQuorum }, organizationPolicy),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringContaining("policy.organization") as unknown,
      });
    }
  });

  it("refuses an operation that carries no transaction before claiming it, so a refusal never spends the claim", async () => {
    const store = createInMemoryCantonPrivyReplayStore();
    const env = await setup({ appKeyMember: false, replayStore: store });
    // A token the backend's secret signed but with no prepared transaction in its state.
    const issuer = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      now: env.now,
    });
    const prepared = await issuer.issue({
      requestId: "no-transaction",
      purpose: "interactive-submission",
      partyId: env.partyId,
      publicKeyDer: env.key.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex: "ab".repeat(32),
      state: { organization: true },
    });
    const response = await env.backend.handle(
      {
        protocol: RPC_PROTOCOL,
        version: PROTOCOL_VERSION,
        op: "execute",
        account: {
          partyId: env.partyId,
          publicKeyDer: env.key.publicKeyDer,
        },
        params: {
          operationId: prepared.operationId,
          requestId: prepared.requestId,
          bindingToken: prepared.bindingToken,
          publicKeyDer: env.key.publicKeyDer,
          signatureBase64: bytesToBase64(
            Uint8Array.from(
              Buffer.from(await env.key.signHex(prepared.payloadHex), "hex"),
            ),
          ),
          organization: true,
        },
      },
      { userId: ALICE },
    );
    expect(response.body).toMatchObject({
      error: { code: -32603, data: { submitted: false } },
    });
    await expect(
      store.isClaimed!({ operationId: prepared.operationId }),
    ).resolves.toBe(false);
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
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
        proposeOrganizationTransaction({
          ...env.base(ALICE),
          ttlMs: HOUR,
          commands: [mintOfferCommand()],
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
    const status = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      commands: [mintOfferCommand()],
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

  it("under hashing scheme V3, sends the proposal's expiry as maxRecordTime and clamps it to the transaction's own", async () => {
    const env = await setup({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    const status = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: 4 * HOUR,
      commands: [mintOfferCommand()],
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
    const clamped = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: 4 * HOUR,
      commands: [
        mintOfferCommand(
          "00d200000000000000000000000000000000000000000000000000000000000000",
        ),
      ],
    });
    expect(clamped.ticket.prepared.expiresAt).toBe(
      new Date(NOW + HOUR).toISOString(),
    );
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenLastCalledWith(
      expect.objectContaining({
        expiresAtMs: NOW + HOUR,
      }),
    );
  });
});

describe("organization accounts that resolveAccount marks (an organization backend served over HTTP)", () => {
  /** A backend whose resolveAccount marks the organization's party as an organization's while `marked.value`. */
  async function markedSetup(
    resolved: (claimed: Cip103Account) => Readonly<Record<string, unknown>> = (
      claimed,
    ) => ({
      ...claimed,
      organization: true,
    }),
    options: Omit<Parameters<typeof setup>[0], "resolveAccount"> = {},
  ) {
    const marked = { value: true };
    const env = await setup({
      ...options,
      resolveAccount: async (_auth, claimed) =>
        (marked.value ? resolved(claimed) : claimed) as CantonPrivyAccount,
    });
    const account = {
      partyId: env.partyId,
      publicKeyDer: env.key.publicKeyDer,
    };
    const call = async (op: string, params: unknown, userId = ALICE) =>
      (
        await env.backend.handle(
          {
            protocol: RPC_PROTOCOL,
            version: PROTOCOL_VERSION,
            op,
            account,
            params,
          },
          { userId },
        )
      ).body as {
        readonly result?: Readonly<Record<string, unknown>>;
        readonly error?: { readonly code: number; readonly data?: unknown };
      };
    const signed = async (prepared: Readonly<Record<string, unknown>>) => ({
      operationId: prepared["operationId"],
      requestId: prepared["requestId"],
      bindingToken: prepared["bindingToken"],
      publicKeyDer: env.key.publicKeyDer,
      signatureBase64: bytesToBase64(
        Uint8Array.from(
          Buffer.from(
            await env.key.signHex(prepared["payloadHex"] as string),
            "hex",
          ),
        ),
      ),
    });
    return { env, marked, call, signed };
  }
  const refusedUnmarked = {
    error: {
      code: -32602,
      message: expect.stringContaining("organization"),
      data: { submitted: false },
    },
  };

  it("refuses an unmarked prepare before the actor hook, the command policy and the ledger; a marked one asks the hook", async () => {
    const { env, call } = await markedSetup();
    const params = {
      commandId: "cmd-unmarked",
      commands: [mintOfferCommand()],
    };
    expect(await call("prepare", params)).toMatchObject(refusedUnmarked);
    expect(env.authorizeActor).not.toHaveBeenCalled();
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();

    expect(
      await call("prepare", { ...params, organization: {} }),
    ).toMatchObject({ result: { operationId: expect.any(String) } });
    expect(
      env.authorizeActor.mock.calls.map(([input]) => input.action),
    ).toEqual(["propose"]);
    // A personal account (unmarked, or organization: false) is unaffected.
    for (const resolved of [
      (claimed: Cip103Account) => ({ ...claimed }),
      (claimed: Cip103Account) => ({
        ...claimed,
        organization: false,
      }),
    ]) {
      const personal = await markedSetup(resolved);
      expect(
        await personal.call("prepare", {
          commandId: "cmd-personal",
          commands: [mintOfferCommand()],
        }),
      ).toMatchObject({ result: { operationId: expect.any(String) } });
      expect(personal.env.authorizeActor).not.toHaveBeenCalled();
    }
  });

  it("refuses an unmarked prepareParty before the actor hook, the party policy and the topology", async () => {
    const { env, call } = await markedSetup();
    const params = { requestId: "party-unmarked", partyHint: "acme" };
    expect(await call("prepareParty", params)).toMatchObject(refusedUnmarked);
    expect(env.authorizeActor).not.toHaveBeenCalled();
    expect(env.authorizeParty).not.toHaveBeenCalled();
    expect(env.partyLedger.generateTopology).not.toHaveBeenCalled();
    expect(
      await call("prepareParty", { ...params, organization: {} }),
    ).toMatchObject({ result: { operationId: expect.any(String) } });
    expect(
      env.authorizeActor.mock.calls.map(([input]) => input.action),
    ).toEqual(["propose"]);
  });

  it("refuses an unmarked allocateParty before the ledger, leaving a plain topology prepared earlier unspent", async () => {
    const { env, marked, call, signed } = await markedSetup();
    // Prepared while the app did not mark the account yet: a plain topology.
    marked.value = false;
    const prepared = await call("prepareParty", {
      requestId: "party-plain",
      partyHint: "acme",
    });
    expect(prepared.result).toBeDefined();
    const submission = await signed(prepared.result!);
    marked.value = true;
    expect(await call("allocateParty", submission)).toMatchObject(
      refusedUnmarked,
    );
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
    expect(env.authorizeActor).not.toHaveBeenCalled();
    // Marked, a plain topology is still not an organization's proposal.
    expect(
      await call("allocateParty", { ...submission, organization: true }),
    ).toMatchObject({ error: { code: -32602, data: { submitted: false } } });
    expect(env.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses to execute a plain operation for a marked account, before the claim and the ledger", async () => {
    const { env, marked, call, signed } = await markedSetup();
    marked.value = false;
    const prepared = await call("prepare", {
      commandId: "cmd-plain",
      commands: [mintOfferCommand()],
    });
    expect(prepared.result).toBeDefined();
    const submission = await signed(prepared.result!);
    marked.value = true;
    expect(await call("execute", submission)).toMatchObject({
      error: { code: -32602, data: { submitted: false } },
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(env.authorizeActor).not.toHaveBeenCalled();
    // Nothing was claimed: unmarked again, the same submission executes.
    marked.value = false;
    expect(await call("execute", submission)).toMatchObject({
      result: { commandId: "cmd-plain" },
    });
  });

  it("passes the default policy's failed coverage read at an organization execute to onError as the cause, answering 4100", async () => {
    const events: Array<{ readonly code: number; readonly cause?: unknown }> =
      [];
    const { env, call, signed } = await markedSetup(undefined, {
      commands: tokenStandardPolicy<Auth>({ now: () => NOW }),
      onError: (event: { readonly code: number; readonly cause?: unknown }) => {
        events.push(event);
      },
    });
    const noPreapproval = async (input: { readonly resource: string }) =>
      input.resource === "/v2/state/ledger-end" ? { offset: 9 } : [];
    env.ledger.read.mockImplementation(noPreapproval);
    const preapproval = {
      CreateCommand: {
        templateId:
          "#utility-registry-app-v0:Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval",
        createArguments: {
          operator: `operator::1220${"2".repeat(64)}`,
          receiver: env.partyId,
          instrumentAdmin: `registrar::1220${"1".repeat(64)}`,
          instrumentAllowances: [{ id: "CNTN" }],
        },
      },
    };
    const prepared = await call("prepare", {
      commandId: "cmd-preapproval",
      commands: [preapproval],
      organization: {},
    });
    expect(prepared.result).toBeDefined();
    const submission = await signed(prepared.result!);

    const down = { status: 503 };
    env.ledger.read.mockRejectedValue(down);
    const answer = await call("execute", { ...submission, organization: true });
    expect(answer).toMatchObject({
      error: {
        code: 4100,
        message: "The command is no longer allowed for this organization.",
      },
    });
    // The read failure is the server's own: it never reaches the response.
    expect(JSON.stringify(answer)).not.toContain("503");
    expect(JSON.stringify(answer)).not.toContain("cause");
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(events.filter((event) => event.code === 4100)).toHaveLength(1);
    expect(events.find((event) => event.code === 4100)?.cause).toBe(down);
  });

  it("tells the command policy an organization operation from another account's command", async () => {
    const authorizeCommand = vi.fn(
      (_input: { readonly organization: boolean }) => true,
    );
    const commands = decide(authorizeCommand);
    const check = vi.fn((input: CantonPrivyCommandCheckInput<Auth>) =>
      commands.check(input),
    );
    const { call, signed } = await markedSetup(undefined, {
      commands: { check },
    });
    const prepared = await call("prepare", {
      commandId: "cmd-org",
      commands: [mintOfferCommand()],
      organization: {},
    });
    expect(
      await call("execute", {
        ...(await signed(prepared.result!)),
        organization: true,
      }),
    ).toMatchObject({ result: { commandId: "cmd-org" } });
    // Asked at prepare and again at execute, each time as an organization operation.
    expect(
      check.mock.calls.map(([input]) => [
        input.operation,
        input.account.organization,
      ]),
    ).toEqual([
      ["prepare", true],
      ["organization.execute", true],
    ]);
    expect(
      authorizeCommand.mock.calls.map(([input]) => input.organization),
    ).toEqual([true, true]);
    const personal = await markedSetup((claimed) => ({ ...claimed }), {
      commands: { check },
    });
    check.mockClear();
    authorizeCommand.mockClear();
    expect(
      await personal.call("prepare", {
        commandId: "cmd-personal",
        commands: [mintOfferCommand()],
      }),
    ).toMatchObject({ result: { operationId: expect.any(String) } });
    expect(check).toHaveBeenCalledWith(
      expect.objectContaining({
        operation: "prepare",
        account: expect.objectContaining({ organization: false }) as unknown,
      }),
    );
    expect(authorizeCommand).toHaveBeenCalledWith(
      expect.objectContaining({ organization: false }),
    );
  });

  describe("the signers an operation was prepared under (organization.keyQuorum)", () => {
    const REPLACED: PrivyKeyQuorumOwner = {
      keyQuorumId: "kq-acme",
      threshold: 2,
      userIds: [ALICE, CAROL, MALLORY],
      authorizationPublicKeysDer: [],
    };

    it("closes a transaction prepared under other signers at execute, whoever submits its signature, before any hook or the ledger", async () => {
      const { env, call, signed } = await markedSetup();
      const prepared = await call("prepare", {
        commandId: "cmd-old-signers",
        commands: [mintOfferCommand()],
        organization: {},
      });
      const submission = {
        ...(await signed(prepared.result!)),
        organization: true,
      };
      // The signers change: Bob is removed. A current member (Alice) holds a signature produced under the old ones.
      env.declare(REPLACED);
      env.authorizeActor.mockClear();
      expect(await call("execute", submission)).toMatchObject({
        error: {
          code: -32000,
          message: expect.stringContaining("nothing was submitted"),
          data: {
            superseded: true,
            submitted: false,
            operationId: prepared.result!["operationId"],
          },
        },
      });
      expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
      expect(env.authorizeActor).not.toHaveBeenCalled();
      // Closed for good: even back under the old signers it never executes, and a repeat is outcome unknown.
      env.declare(env.quorum);
      expect(await call("execute", submission)).toMatchObject({
        error: { code: -32002 },
      });
      expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    });

    it("executes under the signers it was prepared under, whatever order the app lists them in", async () => {
      const { env, call, signed } = await markedSetup();
      const prepared = await call("prepare", {
        commandId: "cmd-same-signers",
        commands: [mintOfferCommand()],
        organization: {},
      });
      env.declare({
        ...env.quorum,
        userIds: [...env.quorum.userIds].reverse(),
      });
      expect(
        await call("execute", {
          ...(await signed(prepared.result!)),
          organization: true,
        }),
      ).toMatchObject({ result: { commandId: "cmd-same-signers" } });
      expect(env.keyQuorum).toHaveBeenCalledWith({
        caller: { userId: ALICE },
        account: expect.objectContaining({ partyId: env.partyId }) as unknown,
        kind: "transaction",
      });
    });

    it("closes a party proposal made under other signers at allocateParty, before the actor hook or the ledger", async () => {
      const { env, call, signed } = await markedSetup();
      const prepared = await call("prepareParty", {
        requestId: "party-old-signers",
        partyHint: "acme",
        organization: {},
      });
      const submission = {
        ...(await signed(prepared.result!)),
        organization: true,
      };
      env.declare(REPLACED);
      env.authorizeActor.mockClear();
      expect(await call("allocateParty", submission)).toMatchObject({
        error: { code: -32000, data: { superseded: true, submitted: false } },
      });
      expect(env.partyLedger.allocate).not.toHaveBeenCalled();
      expect(env.authorizeActor).not.toHaveBeenCalled();
      env.declare(env.quorum);
      expect(await call("allocateParty", submission)).toMatchObject({
        error: { code: -32002 },
      });
      expect(env.partyLedger.allocate).not.toHaveBeenCalled();
    });

    it("refuses with submitted: false and claims nothing when the app's declaration cannot be read", async () => {
      const { env, call, signed } = await markedSetup();
      for (const answer of [
        () => {
          throw new Error("database down");
        },
        () => ({ ...env.quorum, threshold: 9 }),
        () => "kq-acme",
      ]) {
        env.keyQuorum.mockImplementationOnce(
          answer as () => PrivyKeyQuorumOwner,
        );
        expect(
          await call("prepare", {
            commandId: "cmd-unread",
            commands: [mintOfferCommand()],
            organization: {},
          }),
        ).toMatchObject({
          error: { code: -32603, data: { submitted: false } },
        });
      }
      expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
      const prepared = await call("prepare", {
        commandId: "cmd-unread",
        commands: [mintOfferCommand()],
        organization: {},
      });
      const submission = {
        ...(await signed(prepared.result!)),
        organization: true,
      };
      env.keyQuorum.mockImplementationOnce(() => {
        throw new Error("database down");
      });
      expect(await call("execute", submission)).toMatchObject({
        error: { code: -32603, data: { submitted: false } },
      });
      expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
      // Unclaimed: once the declaration reads again, it executes.
      expect(await call("execute", submission)).toMatchObject({
        result: { commandId: "cmd-unread" },
      });
    });

    it("closes an executed intent without the actor once the signers changed, and asks it otherwise", async () => {
      const { env, call } = await markedSetup();
      const close = (
        prepared: Readonly<Record<string, unknown>>,
        userId: string,
      ) =>
        call(
          "organizationAction",
          {
            action: "close",
            operationId: prepared["operationId"],
            requestId: prepared["requestId"],
            bindingToken: prepared["bindingToken"],
            payloadHex: prepared["payloadHex"],
            intentStatus: "executed",
          },
          userId,
        );
      const first = await call("prepare", {
        commandId: "cmd-close-1",
        commands: [mintOfferCommand()],
        organization: {},
      });
      // Unchanged signers: the caller's word, so the actor hook decides (Mallory is refused, nothing is claimed).
      expect(await close(first.result!, MALLORY)).toMatchObject({
        error: { code: 4100 },
      });
      expect(env.authorizeActor).toHaveBeenLastCalledWith(
        expect.objectContaining({
          action: "close",
          caller: { userId: MALLORY },
        }),
      );
      expect(await close(first.result!, ALICE)).toMatchObject({
        result: { action: "close" },
      });
      const second = await call("prepare", {
        commandId: "cmd-close-2",
        commands: [mintOfferCommand()],
        organization: {},
      });
      env.declare(REPLACED);
      env.authorizeActor.mockClear();
      // Changed signers: it can never execute, so it closes without asking, even for a caller the hook refuses.
      expect(await close(second.result!, MALLORY)).toMatchObject({
        result: { action: "close" },
      });
      expect(env.authorizeActor).not.toHaveBeenCalled();
    });
  });

  it("serves lookups without a flag or an actor, and refuses a marker that is not a boolean", async () => {
    const { env, call } = await markedSetup();
    expect(await call("findParty", { partyHint: "acme" })).toMatchObject({
      result: { partyId: env.partyId, exists: false },
    });
    expect(env.authorizeActor).not.toHaveBeenCalled();

    for (const organization of ["yes", 1, null, {}]) {
      const odd = await markedSetup((claimed) => ({
        ...claimed,
        organization,
      }));
      for (const [op, params] of [
        ["findParty", { partyHint: "acme" }],
        [
          "prepare",
          {
            commandId: "cmd-odd",
            commands: [mintOfferCommand()],
            organization: {},
          },
        ],
      ] as const) {
        expect(await odd.call(op, params), String(organization)).toMatchObject({
          error: { code: 4100 },
        });
      }
      expect(odd.env.authorizeActor).not.toHaveBeenCalled();
      expect(odd.env.ledger.prepareSubmission).not.toHaveBeenCalled();
      expect(odd.env.partyLedger.findParty).not.toHaveBeenCalled();
    }
  });

  it("runs a transaction approved over time unchanged when the account is marked", async () => {
    const { env } = await markedSetup();
    const proposed = await proposeOrganizationTransaction({
      ...env.base(ALICE),
      ttlMs: HOUR,
      commands: [mintOfferCommand()],
      commandId: "org-marked-1",
    });
    if (proposed.status !== "pending") throw new Error("not pending");
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(BOB),
      ticket: proposed.ticket,
      approval: { userId: BOB, jwt: JWTS[BOB] as string },
    });
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(CAROL),
        ticket: proposed.ticket,
        approval: { userId: CAROL, jwt: JWTS[CAROL] as string },
      }),
    ).resolves.toMatchObject({ status: "executed" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });
});

describe("server.organization(spec)", () => {
  /** The facade for `userId` (the spec's `auth`), with the server's clock. */
  const orgFor = (
    env: Awaited<ReturnType<typeof setup>>,
    userId: string,
    extra: { readonly partyId?: string | null } = {},
  ) =>
    env.server.organization({
      wallet: env.spec,
      ...(extra.partyId === null
        ? {}
        : { partyId: extra.partyId ?? env.partyId }),
      auth: { userId },
    });

  it("binds the organization to the server: its privy adapter, audience and backend", async () => {
    const env = await setup();
    const ticket = await orgFor(env, ALICE).propose({
      kind: "transaction",
      submission: { commands: [appCommand()] },
      ttlMs: HOUR,
    });
    expect(ticket).toMatchObject({ version: 1, kind: "transaction" });
    expect("action" in ticket).toBe(false);
    await expect(orgFor(env, "job").status(ticket)).resolves.toEqual({
      state: "pending",
      approvals: 0,
      required: 2,
      expiresAtMs: NOW + HOUR,
    });
    expect(env.authorizeActor).toHaveBeenCalledWith(
      expect.objectContaining({ action: "propose", caller: { userId: ALICE } }),
    );
  });

  it("throws only CantonPrivyError, a backend refusal wrapped with its rpcCode", async () => {
    const env = await setup({
      authorizeActor: (input) => input.action !== "propose",
    });
    const refused = await orgFor(env, ALICE)
      .propose({
        kind: "transaction",
        submission: { commands: [appCommand()] },
        ttlMs: HOUR,
      })
      .catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(CantonPrivyError);
    expect(refused).toMatchObject({
      code: "POLICY_DENIED",
      rpcCode: 4100,
      outcome: "not-submitted",
      safeContext: { submitted: false },
    });
  });

  /** Proposes through the facade and records ALICE's approval: CAROL's is the one that meets the threshold. */
  async function proposedWithOneApproval(
    env: Awaited<ReturnType<typeof setup>>,
  ) {
    const ticket = await orgFor(env, ALICE).propose({
      kind: "transaction",
      submission: { commands: [appCommand()] },
      ttlMs: HOUR,
    });
    await expect(
      orgFor(env, ALICE).approve(ticket, {
        userId: ALICE,
        jwt: JWTS[ALICE] as string,
      }),
    ).resolves.toMatchObject({ state: "pending", approvals: 1, required: 2 });
    return { org: orgFor(env, CAROL), ticket };
  }

  it("executes on the approval that meets the threshold, and returns terminal states instead of throwing them", async () => {
    const env = await setup({ appKeyMember: false });
    const { org, ticket } = await proposedWithOneApproval(env);
    await expect(
      org.approve(ticket, { userId: CAROL, jwt: JWTS[CAROL] as string }),
    ).resolves.toEqual({
      state: "executed",
      kind: "transaction",
      updateId: "update-1",
      commandId: expect.any(String) as unknown,
      completionOffset: 42,
    });

    const rejected = await orgFor(env, ALICE).propose({
      kind: "transaction",
      submission: {
        commands: [
          appCommand(
            "00d200000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
      },
      ttlMs: HOUR,
    });
    await expect(orgFor(env, ALICE).reject(rejected)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
    await expect(orgFor(env, "job").status(rejected)).rejects.toMatchObject({
      code: "LEDGER_OUTCOME_UNKNOWN",
    });

    const expiring = await orgFor(env, ALICE).propose({
      kind: "transaction",
      submission: {
        commands: [
          appCommand(
            "00d300000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
      },
      ttlMs: HOUR,
    });
    env.advance(HOUR + 1);
    await expect(orgFor(env, "job").status(expiring)).resolves.toEqual({
      state: "expired",
      code: "SIGNING_REQUEST_EXPIRED",
    });
  });

  it("returns the ledger's rejection at execute as failed LEDGER_REJECTED, and never executes it again", async () => {
    const env = await setup({ appKeyMember: false });
    const { org, ticket } = await proposedWithOneApproval(env);
    env.ledger.executeSubmissionAndWait.mockRejectedValueOnce({
      code: -32003,
      message: "CONTRACT_NOT_FOUND",
    });
    await expect(
      org.approve(ticket, { userId: CAROL, jwt: JWTS[CAROL] as string }),
    ).resolves.toEqual({ state: "failed", code: "LEDGER_REJECTED" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    // The operation is claimed: a later status cannot tell what became of it (as after a rejection) and never runs
    // the ledger again.
    await expect(orgFor(env, "job").status(ticket)).rejects.toMatchObject({
      code: "LEDGER_OUTCOME_UNKNOWN",
    });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("returns an execute the ledger port never sent as failed BACKEND_REFUSED: its claim is spent, so a retry could only read claimed", async () => {
    const env = await setup({
      appKeyMember: false,
      replayStore: { ...createInMemoryCantonPrivyReplayStore(), shared: true },
    });
    const { org, ticket } = await proposedWithOneApproval(env);
    env.ledger.executeSubmissionAndWait.mockRejectedValueOnce(
      new LedgerNotSentError(new Error("no token")),
    );
    await expect(
      org.approve(ticket, { userId: CAROL, jwt: JWTS[CAROL] as string }),
    ).resolves.toEqual({ state: "failed", code: "BACKEND_REFUSED" });
    await expect(
      orgFor(env, "job").resumeByIntent({
        intentId: ticket.intentId,
        loadTicket: () => ticket,
      }),
    ).resolves.toMatchObject({ status: { state: "claimed" } });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("throws a Privy outage at execute, which leaves the proposal open: the next status executes it", async () => {
    let outage = false;
    const env = await setup({
      appKeyMember: false,
      authorizeActor: (input) => {
        if (outage && input.action === "execute") {
          throw new CantonPrivyError("PRIVY_UNAVAILABLE", "identity", "down");
        }
        return true;
      },
    });
    const { org, ticket } = await proposedWithOneApproval(env);
    outage = true;
    await expect(
      org.approve(ticket, { userId: CAROL, jwt: JWTS[CAROL] as string }),
    ).rejects.toMatchObject({
      code: "BACKEND_REFUSED",
      category: "unavailable",
      outcome: "not-submitted",
    });
    outage = false;
    await expect(org.status(ticket)).resolves.toMatchObject({
      state: "executed",
    });
  });

  it("throws an execute the ledger port never sent as outcome unknown when the store does not declare shared: true", async () => {
    const env = await setup({ appKeyMember: false });
    const { org, ticket } = await proposedWithOneApproval(env);
    env.ledger.executeSubmissionAndWait.mockRejectedValueOnce(
      new LedgerNotSentError(new Error("no token")),
    );
    await expect(
      org.approve(ticket, { userId: CAROL, jwt: JWTS[CAROL] as string }),
    ).rejects.toMatchObject({
      code: "LEDGER_OUTCOME_UNKNOWN",
      outcome: "unknown",
    });
  });

  it("returns Privy's policy refusal as failed PRIVY_POLICY_DENIED", async () => {
    const env = await setup();
    const ticket = await orgFor(env, ALICE).propose({
      kind: "transaction",
      submission: { commands: [appCommand()] },
      ttlMs: HOUR,
    });
    const stored = env.privy.intents.get(ticket.intentId);
    if (stored === undefined) throw new Error("no intent");
    stored.status = "failed";
    stored.actionStatusCode = 400;
    await expect(orgFor(env, "job").status(ticket)).resolves.toEqual({
      state: "failed",
      code: "PRIVY_POLICY_DENIED",
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses a ticket of no known kind or version before anything is asked", async () => {
    const env = await setup();
    const ticket = await orgFor(env, ALICE).propose({
      kind: "transaction",
      submission: { commands: [appCommand()] },
      ttlMs: HOUR,
    });
    const reads = env.privy.adapter.getIntent.mock.calls.length;
    for (const bad of [
      { ...ticket, version: 2 },
      { ...ticket, kind: "other" },
      (({ kind: _kind, ...rest }) => rest)(ticket),
    ]) {
      await expect(
        orgFor(env, "job").status(bad as never),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(env.privy.adapter.getIntent.mock.calls.length).toBe(reads);
  });

  it("reports a lost authorizeIntent answer as outcome unknown, never not-submitted: Privy may have signed", async () => {
    const env = await setup({ appKeyMember: false });
    const { org, ticket } = await proposedWithOneApproval(env);
    const authorize = env.privy.adapter.authorizeIntent.getMockImplementation();
    if (authorize === undefined) throw new Error("no fake authorizeIntent");
    // Privy counts the approval (the threshold is met, so it signs), and the answer is lost on the way back.
    env.privy.adapter.authorizeIntent.mockImplementationOnce(async (input) => {
      await authorize(input);
      throw new Error("socket hang up");
    });
    const error = await org
      .approve(ticket, { userId: CAROL, jwt: JWTS[CAROL] as string })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      outcome: "unknown",
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    // The intent was signed: a status call runs it once; proposing again would have made a second executable operation.
    await expect(orgFor(env, "job").status(ticket)).resolves.toMatchObject({
      state: "executed",
    });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("reports an approval cancelled while Privy is asked as outcome unknown, and one cancelled before as not-submitted", async () => {
    const env = await setup({ appKeyMember: false });
    const { org, ticket } = await proposedWithOneApproval(env);
    const authorize = env.privy.adapter.authorizeIntent.getMockImplementation();
    if (authorize === undefined) throw new Error("no fake authorizeIntent");
    const before = new AbortController();
    before.abort();
    await expect(
      org.approve(
        ticket,
        { userId: CAROL, jwt: JWTS[CAROL] as string },
        { signal: before.signal },
      ),
    ).rejects.toMatchObject({
      code: "SIGNING_ABORTED",
      outcome: "not-submitted",
    });
    const during = new AbortController();
    env.privy.adapter.authorizeIntent.mockImplementationOnce(async (input) => {
      const record = await authorize(input);
      during.abort();
      return record;
    });
    await expect(
      org.approve(
        ticket,
        { userId: CAROL, jwt: JWTS[CAROL] as string },
        { signal: during.signal },
      ),
    ).rejects.toMatchObject({ code: "SIGNING_ABORTED", outcome: "unknown" });
  });

  it("reports an intent Privy calls executed without its signature as outcome unknown", async () => {
    const env = await setup({ appKeyMember: false });
    const { org, ticket } = await proposedWithOneApproval(env);
    const authorize = env.privy.adapter.authorizeIntent.getMockImplementation();
    if (authorize === undefined) throw new Error("no fake authorizeIntent");
    env.privy.adapter.authorizeIntent.mockImplementationOnce(async (input) => {
      const record = await authorize(input);
      if (!("signatureHex" in record))
        throw new Error("expected a raw-sign intent");
      const { signatureHex: _signature, ...unsigned } = record;
      return unsigned;
    });
    await expect(
      org.approve(ticket, { userId: CAROL, jwt: JWTS[CAROL] as string }),
    ).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      outcome: "unknown",
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses a transaction call without the spec's partyId or auth, and a spec of unknown fields", async () => {
    const env = await setup();
    await expect(
      orgFor(env, ALICE, { partyId: null }).propose({
        kind: "transaction",
        submission: { commands: [appCommand()] },
        ttlMs: HOUR,
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("partyId") as unknown,
    });
    await expect(
      env.server
        .organization({ wallet: env.spec, partyId: env.partyId })
        .propose({
          kind: "transaction",
          submission: { commands: [appCommand()] },
        }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining("auth") as unknown,
    });
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(() =>
      env.server.organization({
        wallet: env.spec,
        extra: true,
      } as never),
    ).toThrow(
      expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
    );
    for (const actions of [
      [],
      ["allocation.allocate"],
      ["transfer", "transfer"],
    ]) {
      expect(() =>
        env.server.organization({
          wallet: env.spec,
          actions: actions as never,
        }),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    }
    // The adapter is the server's: a spec that names its own is refused.
    expect(() =>
      env.server.organization({ wallet: env.wallet as never }),
    ).toThrow(
      expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
    );
  });

  /** A command policy that allows the app's own template only, and records the commands it was asked about. */
  function recordingCommands() {
    const asked: { operation: string; contractIds: string[] }[] = [];
    const commands: CantonPrivyCommandPolicy<Auth> = {
      check: async (input) => {
        asked.push({
          operation: input.operation,
          contractIds: input.commands.map((command): string =>
            "ExerciseCommand" in command
              ? String(command.ExerciseCommand.contractId)
              : "",
          ),
        });
        return input.commands.every(
          (command) =>
            "ExerciseCommand" in command &&
            command.ExerciseCommand.templateId === APP_TEMPLATE,
        )
          ? { allow: true }
          : { allow: false };
      },
    };
    return { asked, commands };
  }

  it("proposes, approves and executes a raw submission of 2 and of 32 commands, asking the command policy about all of them at prepare and execute", async () => {
    for (const count of [2, MAX_COMMANDS_PER_SUBMISSION]) {
      const { asked, commands } = recordingCommands();
      const env = await setup({ appKeyMember: false, commands });
      const contractIds = Array.from(
        { length: count },
        (_, index) => `00e${String(index)}`,
      );
      const submitted = contractIds.map((id) => appCommand(id));
      const ticket = await orgFor(env, ALICE).propose({
        kind: "transaction",
        submission: {
          commands: submitted as [Cip103Command, ...Cip103Command[]],
        },
        ttlMs: HOUR,
      });
      expect(env.ledger.prepareSubmission).toHaveBeenCalledWith(
        expect.objectContaining({ commands: submitted }),
      );
      await expect(
        orgFor(env, ALICE).approve(ticket, {
          userId: ALICE,
          jwt: JWTS[ALICE] as string,
        }),
      ).resolves.toMatchObject({ state: "pending", approvals: 1 });
      await expect(
        orgFor(env, CAROL).approve(ticket, {
          userId: CAROL,
          jwt: JWTS[CAROL] as string,
        }),
      ).resolves.toMatchObject({ state: "executed", kind: "transaction" });
      expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
      expect(asked).toEqual([
        { operation: "prepare", contractIds },
        { operation: "organization.execute", contractIds },
      ]);
    }
  });

  it("refuses a raw submission of 33 commands, or with a CNTN token command among others, before anything is asked", async () => {
    const env = await setup();
    await expect(
      orgFor(env, ALICE).propose({
        kind: "transaction",
        submission: {
          commands: Array.from(
            { length: MAX_COMMANDS_PER_SUBMISSION + 1 },
            () => appCommand(),
          ) as never,
        },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      orgFor(env, ALICE).propose({
        kind: "transaction",
        submission: {
          commands: [
            appCommand(),
            mintOfferCommand(
              "00d200000000000000000000000000000000000000000000000000000000000000",
            ),
          ],
        },
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    await expect(
      env.server
        .organization({
          wallet: env.spec,
          partyId: env.partyId,
          auth: { userId: ALICE },
          actions: ["transfer"],
        })
        .propose({
          kind: "transaction",
          submission: {
            commands: [
              mintOfferCommand(
                "00d200000000000000000000000000000000000000000000000000000000000000",
              ),
              appCommand(),
            ],
          },
        }),
    ).rejects.toMatchObject({ code: "POLICY_DENIED" });
    expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("refuses a raw submission with a token command the SDK cannot read (a package ID, another argument), alone or among others", async () => {
    const env = await setup();
    const pkg = "ab".repeat(32);
    const offer = mintOfferCommand(
      "00d200000000000000000000000000000000000000000000000000000000000000",
    ) as {
      ExerciseCommand: Record<string, unknown>;
    };
    const transfer = {
      ExerciseCommand: {
        templateId: TRANSFER_FACTORY,
        contractId:
          "00d300000000000000000000000000000000000000000000000000000000000000",
        choice: "TransferFactory_Transfer",
        choiceArgument: { expectedAdmin: env.partyId, transfer: {} },
      },
    } as unknown as Cip103Command;
    const variants: Cip103Command[] = [
      // The same mint offer accept, its template named by package ID.
      {
        ExerciseCommand: {
          ...offer.ExerciseCommand,
          templateId: `${pkg}:Utility.Registry.App.V0.Model.Mint:MintOffer`,
        },
      } as unknown as Cip103Command,
      // The canonical template with an extra key in its argument.
      {
        ExerciseCommand: {
          ...offer.ExerciseCommand,
          choiceArgument: {
            extraArgs: {
              context: { values: {} },
              meta: { values: { x: "y" } },
            },
            more: true,
          },
        },
      } as unknown as Cip103Command,
      // A transfer by package ID, with an argument the SDK cannot read.
      {
        ExerciseCommand: {
          ...(transfer as { ExerciseCommand: Record<string, unknown> })
            .ExerciseCommand,
          templateId: `${pkg}:Splice.Api.Token.TransferInstructionV1:TransferFactory`,
        },
      } as unknown as Cip103Command,
      transfer,
      // A token choice on a template of another name.
      {
        ExerciseCommand: {
          templateId: `${pkg}:Some.Module:Wrapper`,
          contractId:
            "00d400000000000000000000000000000000000000000000000000000000000000",
          choice: "AllocationFactory_RequestBurn",
          choiceArgument: {},
        },
      } as unknown as Cip103Command,
    ];
    for (const command of variants) {
      for (const commands of [[command], [appCommand(), command]]) {
        await expect(
          orgFor(env, ALICE).propose({
            kind: "transaction",
            submission: { commands: commands as never },
          }),
        ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
      }
    }
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
    // A ticket whose binding token carries such a command (an older SDK proposed it) is refused at status and approve,
    // before the backend or Privy is asked.
    const ticket = (await orgFor(env, ALICE).propose({
      kind: "transaction",
      submission: {
        commands: [
          appCommand(
            "00e000000000000000000000000000000000000000000000000000000000000000",
          ),
          appCommand(
            "00e100000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
      },
      ttlMs: HOUR,
    })) as CantonPrivyOrganizationTransactionTicket;
    const [prefix, body = "", mac] = ticket.prepared.bindingToken.split(".");
    const decoded = JSON.parse(
      Buffer.from(body, "base64url").toString("utf8"),
    ) as { state: { commands: Cip103Command[] } };
    decoded.state.commands[1] = variants[0] as Cip103Command;
    const carrying = {
      ...ticket,
      prepared: {
        ...ticket.prepared,
        bindingToken: `${String(prefix)}.${Buffer.from(JSON.stringify(decoded), "utf8").toString("base64url")}.${String(mac)}`,
      },
    };
    const authorizations = env.privy.adapter.authorizeIntent.mock.calls.length;
    await expect(orgFor(env, "job").status(carrying)).rejects.toMatchObject({
      code: "SUBMISSION_MISMATCH",
    });
    await expect(
      orgFor(env, CAROL).approve(carrying, {
        userId: CAROL,
        jwt: JWTS[CAROL] as string,
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    expect(env.privy.adapter.authorizeIntent.mock.calls.length).toBe(
      authorizations,
    );
  });

  it("refuses a ticket with one of its commands swapped, before Privy counts the approval or the ledger runs", async () => {
    const { asked, commands } = recordingCommands();
    const env = await setup({ appKeyMember: false, commands });
    const ticket = (await orgFor(env, ALICE).propose({
      kind: "transaction",
      submission: {
        commands: [
          appCommand(
            "00e000000000000000000000000000000000000000000000000000000000000000",
          ),
          appCommand(
            "00e100000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
      },
      ttlMs: HOUR,
    })) as CantonPrivyOrganizationTransactionTicket;
    // The binding token's state carries the commands execute checks again; the backend's MAC covers them.
    const [prefix, body = "", mac] = ticket.prepared.bindingToken.split(".");
    const decoded = JSON.parse(
      Buffer.from(body, "base64url").toString("utf8"),
    ) as { state: { commands: Cip103Command[] } };
    const reencoded = () => ({
      ...ticket,
      prepared: {
        ...ticket.prepared,
        bindingToken: `${String(prefix)}.${Buffer.from(JSON.stringify(decoded), "utf8").toString("base64url")}.${String(mac)}`,
      },
    });
    // Control: the same state, re-encoded under the original MAC, is accepted (the round trip itself is valid).
    await expect(orgFor(env, "job").status(reencoded())).resolves.toMatchObject(
      {
        state: "pending",
      },
    );
    decoded.state.commands[1] = appCommand(
      "00ff00000000000000000000000000000000000000000000000000000000000000",
    );
    const swapped = reencoded();
    // The backend's MAC check refuses it: the binding token no longer verifies.
    const refused = {
      code: "POLICY_DENIED",
      message: "The binding token is not valid for this account.",
    };
    for (const userId of [ALICE, CAROL]) {
      await expect(
        orgFor(env, userId).approve(swapped, {
          userId,
          jwt: JWTS[userId] as string,
        }),
      ).rejects.toMatchObject(refused);
    }
    await expect(orgFor(env, "job").status(swapped)).rejects.toMatchObject(
      refused,
    );
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(asked).toEqual([
      {
        operation: "prepare",
        contractIds: [
          "00e000000000000000000000000000000000000000000000000000000000000000",
          "00e100000000000000000000000000000000000000000000000000000000000000",
        ],
      },
    ]);
  });
});
