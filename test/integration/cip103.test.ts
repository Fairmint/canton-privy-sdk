import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  CantonPrivyError,
  CANTON_PRIVY_SDK_VERSION,
  CIP103_MAX_QUEUED_REQUESTS,
  CantonProviderError,
  isCantonPrivyProvider,
  toSafeCantonPrivyError,
  type Cip103Account,
  type CantonPrivyTransport,
  type Cip103Command,
  type Cip103TxChangedEvent,
  type CantonPrivySigningIntent,
  describeCantonPrivySigningIntent,
  MAX_COMMANDS_PER_SUBMISSION,
} from "../../src/index.js";
import {
  fingerprintEd25519PublicKey,
  encodeCantonPublicKey,
} from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyFetchTransport,
  createCantonPrivyProvider,
  type CantonPrivyAppConfirm,
  type PrivyCantonSignRawHashInput,
} from "../../src/browser.js";
import { ruleCheck } from "../../src/internal/rules.js";
import { isCantonEmbeddedWallet } from "../../src/browser/user-wallet.js";
import {
  TOKEN_WALLET_ACTIONS,
  allowChoices,
  cantonPrivyRpcHttpStatus,
  createInMemoryCantonPrivyReplayStore,
  type CantonLedgerPort,
  type CantonPrivyCommandCheckInput,
  type CantonPrivyOperation,
  type CantonLedgerRead,
  type CantonPartyPort,
  type CantonPrivyReplayStore,
  type PrivyServerWalletPolicy,
} from "../../src/server.js";
import { createCantonPrivyOperationIssuer } from "../../src/internal/issuer.js";
import { readFileSync } from "node:fs";
import { isCantonPrivyUserRejection } from "../../src/index.js";
import { toCantonPrivyError } from "../../src/core/rpc-errors.js";
import { classifyPrivySignFailure } from "../../src/internal/privy-decline.js";
import {
  PRIVY_DECLINES,
  PRIVY_FAILURES,
  mfaEnrollmentCanceled,
  reactAuthMfaCanceled,
} from "../support/privy-errors.js";
import { createCantonPrivyProvider as createManagedProvider } from "../../src/server/managed/provider.js";
import { onboardCantonPrivyParty as onboardManagedParty } from "../../src/server/managed/onboarding.js";
import {
  createCantonPrivyConfirmQueue,
  onboardCantonPrivyParty as onboardUserParty,
} from "../../src/browser.js";
import { authorizeOperation } from "../../src/provider/seam.js";
import {
  allowAllPolicy,
  buildPreparedTransaction,
  createAuthorizationKey,
  createEd25519Key,
  createManagedAdapter,
  createTestBackend,
  createTestLedger,
  createTestPartyLedger as createPartyLedger,
  managedWallet,
  type TestAuth,
  backendFor,
  decide,
  type DecideInput,
  NETWORK_ID,
} from "../support/index.js";
import { MAX_PREPARED_TTL_MS } from "../../src/internal/lifetime.js";
import { MAX_BINDING_TOKEN_LENGTH } from "../../src/internal/schemas.js";
import { base64ToBytes, bytesToBase64 } from "../../src/core/encoding.js";

const packageJson = JSON.parse(
  readFileSync(new URL("../../package.json", import.meta.url), "utf8"),
) as { readonly version: string };

const SECRET = "test-binding-secret-with-32-bytes!!";
const AUDIENCE = "explorer";
const SYNCHRONIZER = "global-domain::1220abcd";
const SESSION = "alice-session";
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const TRANSFER_FACTORY =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory";

/** The shape `@fairmint/canton-node-sdk`'s `acceptMintOfferCommand` builds. */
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

async function createKey(hint = "alice") {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey),
  );
  const publicKeyDer = bytesToBase64(raw);
  return {
    pair,
    publicKeyDer,
    /** Privy's `canton` address: the key's Canton fingerprint. */
    address: fingerprintEd25519PublicKey(publicKeyDer),
    /** Privy's `canton` public key: `00` and the 32-byte key, hex. */
    privyPublicKey: `00${Buffer.from(raw).toString("hex")}`,
    partyId: `${hint}::${fingerprintEd25519PublicKey(publicKeyDer)}`,
    sign: async (message: Uint8Array) =>
      new Uint8Array(
        await crypto.subtle.sign(
          { name: "Ed25519" },
          pair.privateKey,
          Uint8Array.from(message),
        ),
      ),
    verify: async (message: Uint8Array, signatureBase64: string) =>
      crypto.subtle.verify(
        { name: "Ed25519" },
        pair.publicKey,
        Uint8Array.from(base64ToBytes(signatureBase64)),
        Uint8Array.from(message),
      ),
  };
}

type Key = Awaited<ReturnType<typeof createKey>>;

function createLedger(
  overrides: Partial<CantonLedgerPort> = {},
  /** The participant's clock (the backend's, in a test with a fixed one). */
  now: () => number = Date.now,
) {
  let hashes = 0;
  const prepareSubmission = vi.fn<CantonLedgerPort["prepareSubmission"]>(
    async (input) => {
      hashes += 1;
      // A fresh transaction (and hash) per prepare, as Canton's prepared transactions differ.
      return buildPreparedTransaction({
        partyId: input.partyId,
        commandId: input.commandId,
        synchronizerId: input.synchronizerId,
        note: String(hashes),
        preparationTimeMs: now(),
        // A participant prepares under the requested scheme and, under V3 or V4, signs the requested maxRecordTime.
        scheme: input.hashingSchemeVersion,
        ...(input.hashingSchemeVersion !== "HASHING_SCHEME_VERSION_V2"
          ? { maxRecordTime: input.maxRecordTime }
          : {}),
      });
    },
  );
  const executeSubmissionAndWait = vi.fn<
    CantonLedgerPort["executeSubmissionAndWait"]
  >(async () => ({ updateId: "update-1", completionOffset: 42 }));
  const read = vi.fn<CantonLedgerPort["read"]>(async (input) =>
    input.resource === "/v2/state/ledger-end"
      ? { offset: 5 }
      : input.resource === "/v2/state/active-contracts-page"
        ? { activeContracts: [], activeAtOffset: 5, nextPageToken: null }
        : [],
  );
  return {
    prepareSubmission: overrides.prepareSubmission ?? prepareSubmission,
    executeSubmissionAndWait:
      overrides.executeSubmissionAndWait ?? executeSubmissionAndWait,
    read: overrides.read ?? read,
    mocks: { prepareSubmission, executeSubmissionAndWait, read },
  };
}

async function createBackend(
  options: {
    readonly audience?: string;
    readonly ledger?: ReturnType<typeof createLedger>;
    readonly authorizeCommand?: (input: DecideInput<string>) => unknown;
    readonly resolveAccount?: (
      auth: string,
      claimed: Cip103Account,
      op: CantonPrivyOperation,
    ) => Promise<Cip103Account | null>;
    readonly now?: () => number;
    readonly replayStore?: CantonPrivyReplayStore;
    readonly partyLedger?: ReturnType<typeof createPartyLedger> | null;
    readonly authorizeParty?: () => boolean | Promise<boolean>;
    readonly ttlMs?: number;
    readonly hashingSchemeVersion?: "HASHING_SCHEME_VERSION_V2";
  } = {},
) {
  const ledger = options.ledger ?? createLedger();
  const partyLedger =
    options.partyLedger === undefined
      ? createPartyLedger()
      : options.partyLedger;
  const backend = await backendFor<string>({
    networkId: NETWORK_ID,
    audience: options.audience ?? AUDIENCE,
    secret: SECRET,
    replayStore: options.replayStore ?? createInMemoryCantonPrivyReplayStore(),
    ...(options.now ? { now: options.now } : {}),
    ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    ...(options.hashingSchemeVersion !== undefined
      ? { hashingSchemeVersion: options.hashingSchemeVersion }
      : {}),
    ledger,
    synchronizerId: SYNCHRONIZER,
    ...(partyLedger ? { parties: partyLedger } : {}),
    policy: {
      writes: () => true,
      account:
        options.resolveAccount ??
        (async (auth, claimed) => (auth === SESSION ? claimed : null)),
      commands: options.authorizeCommand
        ? decide(options.authorizeCommand)
        : allowChoices(Object.values(TOKEN_WALLET_ACTIONS)),
      party: { allow: options.authorizeParty ?? (() => true) },
    },
  });
  return { backend, ledger, partyLedger };
}

type Backend = Awaited<ReturnType<typeof createBackend>>["backend"];

/** A fetch that serves the backend in-process, with an optional hook per op. */
function backendFetch(
  backend: Backend,
  hook?: (
    op: string,
    body: Record<string, unknown>,
    forward: () => Promise<Response>,
  ) => Promise<Response>,
): typeof fetch {
  return async (_url, init) => {
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    const forward = async () => {
      const response = await backend.handle(body, SESSION);
      return new Response(JSON.stringify(response.body), {
        status: response.status,
      });
    };
    return hook ? hook(String(body["op"]), body, forward) : forward();
  };
}

/** The key as a Privy `canton` embedded wallet, and Privy's `signRawHash` over it (each call kept, with its bytes). */
function privyWallet(key: Key, overrides: Record<string, unknown> = {}) {
  const calls: (PrivyCantonSignRawHashInput & {
    readonly message: Uint8Array;
  })[] = [];
  const signRawHash = vi.fn(
    async (input: PrivyCantonSignRawHashInput): Promise<unknown> => {
      const message = Uint8Array.from(Buffer.from(input.hash.slice(2), "hex"));
      calls.push({ ...input, message });
      return {
        signature: `0x${Buffer.from(await key.sign(message)).toString("hex")}`,
      };
    },
  );
  return {
    wallet: {
      type: "wallet",
      chainType: "canton",
      walletClientType: "privy",
      address: key.address,
      publicKey: key.privyPublicKey,
      ...overrides,
    } as { readonly address: string; readonly publicKey: string },
    signRawHash,
    calls,
  };
}

const APPROVE: CantonPrivyAppConfirm = async () => true;

function userWallet(
  privy: ReturnType<typeof privyWallet>,
  confirm: CantonPrivyAppConfirm = APPROVE,
  signingTimeoutMs?: number,
) {
  return {
    kind: "user" as const,
    privyWallet: privy.wallet,
    signRawHash: privy.signRawHash,
    appConfirm: confirm,
    ...(signingTimeoutMs !== undefined ? { signingTimeoutMs } : {}),
  };
}

async function setup(
  options: {
    readonly confirm?: CantonPrivyAppConfirm;
    readonly hook?: Parameters<typeof backendFetch>[1];
    readonly getHeaders?: () => Promise<Record<string, string>>;
    readonly ledger?: ReturnType<typeof createLedger>;
    readonly client?: (inner: CantonPrivyTransport) => CantonPrivyTransport;
    readonly signingTimeoutMs?: number;
    readonly timeoutMs?: number;
    readonly backendNow?: () => number;
    readonly backendTtlMs?: number;
    readonly maxPreparedTtlMs?: number;
    readonly authorizeCommand?: NonNullable<
      Parameters<typeof createBackend>[0]
    >["authorizeCommand"];
  } = {},
) {
  const key = await createKey();
  const { backend, ledger } = await createBackend({
    ...(options.authorizeCommand
      ? { authorizeCommand: options.authorizeCommand }
      : {}),
    ...(options.ledger ? { ledger: options.ledger } : {}),
    ...(options.backendNow ? { now: options.backendNow } : {}),
    ...(options.backendTtlMs !== undefined
      ? { ttlMs: options.backendTtlMs }
      : {}),
  });
  const privy = privyWallet(key);
  const inner = createCantonPrivyFetchTransport({
    url: "/api/canton",
    fetch: backendFetch(backend, options.hook),
    ...(options.getHeaders ? { getHeaders: options.getHeaders } : {}),
    ...(options.timeoutMs !== undefined
      ? { timeoutMs: options.timeoutMs }
      : {}),
  });
  const provider = await createCantonPrivyProvider({
    audience: AUDIENCE,
    wallet: userWallet(privy, options.confirm, options.signingTimeoutMs),
    partyId: key.partyId,
    networkId: "canton:devnet",
    transport: options.client ? options.client(inner) : inner,
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
  });
  return { key, backend, ledger, privy, provider };
}

/** Stands in for a replay store shared by every instance and durable, as a production backend declares one. */
function sharedReplayStore(): CantonPrivyReplayStore {
  const store = createInMemoryCantonPrivyReplayStore();
  return { claim: (input) => store.claim(input), shared: true };
}

/** The token-wallet rules, except that one exact package preference is allowed too. */
function acceptPreference(expected: readonly string[]) {
  const rules = ruleCheck(Object.values(TOKEN_WALLET_ACTIONS));
  return (input: {
    readonly account: Cip103Account;
    readonly command: Cip103Command;
    readonly packageIdSelectionPreference?: readonly string[];
  }) =>
    JSON.stringify(input.packageIdSelectionPreference ?? []) ===
      JSON.stringify(expected) &&
    rules({ command: input.command, account: input.account });
}

function prepareExecute(params: Record<string, unknown> = {}) {
  return {
    method: "prepareExecuteAndWait",
    params: { commands: [mintOfferCommand()], ...params },
  };
}

function ownershipMessage(partyId: string): string {
  // `buildWalletOwnershipMessage` of @fairmint/canton-node-sdk.
  return [
    "Canton wallet ownership proof",
    "Sign this message only to prove to app.example.com that you control the Canton party below. It is not a transaction: it moves no assets and authorizes nothing on the ledger.",
    "",
    "Version: 1",
    "Domain: app.example.com",
    `Party: ${partyId}`,
    "Network: canton:devnet",
    "Nonce: nonce-0123456789abcdef",
    "Issued At: 2026-11-16T12:00:00.000Z",
    "Expiration Time: 2026-11-16T12:05:00.000Z",
  ].join("\n");
}

/** The binding token with `state.preparedTransaction` replaced and the original MAC kept (a transport's substitution). */
function withPreparedTransaction(
  token: string,
  preparedTransaction: string,
): string {
  const [prefix, body, mac, ...rest] = token.split(".");
  if (prefix === undefined || body === undefined || mac === undefined) {
    throw new Error("unexpected binding token shape");
  }
  const decoded = JSON.parse(
    Buffer.from(body, "base64url").toString("utf8"),
  ) as { operation: unknown; state: Record<string, unknown> };
  decoded.state = { ...decoded.state, preparedTransaction };
  return [
    prefix,
    Buffer.from(JSON.stringify(decoded), "utf8").toString("base64url"),
    mac,
    ...rest,
  ].join(".");
}

describe("CIP-0103 provider", () => {
  it("reports one local account and its network without calling the backend", async () => {
    const { key, provider, ledger } = await setup();
    const fingerprint = fingerprintEd25519PublicKey(key.publicKeyDer);
    const account = await provider.request({ method: "getPrimaryAccount" });
    expect(account).toEqual({
      primary: true,
      partyId: key.partyId,
      status: "allocated",
      hint: "alice",
      publicKey: key.publicKeyDer,
      namespace: fingerprint,
      networkId: "canton:devnet",
      signingProviderId: "privy",
    });
    await expect(provider.request({ method: "listAccounts" })).resolves.toEqual(
      [account],
    );
    await expect(
      provider.request({ method: "getActiveNetwork" }),
    ).resolves.toEqual({ networkId: "canton:devnet" });
    await expect(provider.request({ method: "status" })).resolves.toEqual({
      provider: {
        id: "privy",
        version: CANTON_PRIVY_SDK_VERSION,
        providerType: "browser",
        walletKind: "user",
      },
      connection: { isConnected: true, isNetworkConnected: true },
      network: { networkId: "canton:devnet" },
    });
    expect(CANTON_PRIVY_SDK_VERSION).toBe(packageJson.version);
    expect(ledger.mocks.read).not.toHaveBeenCalled();
  });

  it("refuses a party, network or wallet the provider cannot serve", async () => {
    const key = await createKey();
    const other = await createKey("bob");
    const privy = privyWallet(key);
    const base = {
      audience: AUDIENCE,
      wallet: userWallet(privy),
      partyId: key.partyId,
      networkId: "canton:devnet",
      transport: { call: vi.fn() } as unknown as CantonPrivyTransport,
    };
    await expect(
      createCantonPrivyProvider({ ...base, partyId: other.partyId }),
    ).rejects.toThrow(/fingerprint/u);
    await expect(
      createCantonPrivyProvider({ ...base, networkId: "devnet" }),
    ).rejects.toThrow(/networkId/u);
    for (const overrides of [
      { chainType: "solana" },
      { chainType: "stellar" },
      { walletClientType: "phantom" },
      { publicKey: undefined },
    ]) {
      await expect(
        createCantonPrivyProvider({
          ...base,
          wallet: userWallet(privyWallet(key, overrides)),
        }),
        JSON.stringify(overrides),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    // The address is the key's fingerprint, exactly: another key's is refused before anything is signed.
    for (const overrides of [
      { publicKey: other.privyPublicKey },
      { address: other.address },
    ]) {
      await expect(
        createCantonPrivyProvider({
          ...base,
          wallet: userWallet(privyWallet(key, overrides)),
        }),
      ).rejects.toMatchObject({ code: "WALLET_PUBLIC_KEY_MISMATCH" });
    }
    await expect(
      createCantonPrivyProvider({
        ...base,
        wallet: { ...userWallet(privy), appConfirm: undefined as never },
      }),
    ).rejects.toThrow(/appConfirm is required/u);
    expect(privy.signRawHash).not.toHaveBeenCalled();
  });

  it("prepares, signs in Privy and executes one command as the party", async () => {
    const { key, provider, ledger, privy } = await setup();
    const events: unknown[] = [];
    provider.on("txChanged", (event) => events.push(event));
    const result = await provider.request(
      prepareExecute({ commandId: "cmd-1", actAs: [key.partyId] }),
    );
    expect(result).toEqual({
      tx: {
        status: "executed",
        commandId: "cmd-1",
        payload: { updateId: "update-1", completionOffset: 42 },
      },
    });
    expect(events.map((event) => (event as { status: string }).status)).toEqual(
      ["pending", "signed", "executed"],
    );
    expect(events[1]).toMatchObject({
      commandId: "cmd-1",
      payload: {
        signedBy: fingerprintEd25519PublicKey(key.publicKeyDer),
        party: key.partyId,
      },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith({
      partyId: key.partyId,
      commandId: "cmd-1",
      commands: [mintOfferCommand()],
      disclosedContracts: [],
      synchronizerId: SYNCHRONIZER,
      // The backend's scheme (V3 by default), with the operation's expiry as the maxRecordTime its hash covers.
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/u),
    });
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledWith(
      expect.objectContaining({
        partyId: key.partyId,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
        publicKeyFingerprint: fingerprintEd25519PublicKey(key.publicKeyDer),
      }),
    );
    // The prepared transaction hash itself, as 0x hex, for the canton wallet: no rehash, no prefix.
    expect(privy.calls[0]?.message).toHaveLength(32);
    expect(privy.signRawHash).toHaveBeenCalledWith({
      address: key.address,
      chainType: "canton",
      hash: `0x${(await (ledger.mocks.prepareSubmission.mock.results[0]?.value as Promise<{ preparedTransactionHashHex: string }>)).preparedTransactionHashHex}`,
    });

    // A reused command ID is the safe retry; the ledger deduplicates it.
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-1" })),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
  });

  it("asks the app with the prepared transaction before Privy signs", async () => {
    const confirm = vi.fn(async () => true);
    const confirmed = await setup({ confirm });
    await confirmed.provider.request(prepareExecute({ commandId: "c-2" }));
    expect(confirm.mock.invocationCallOrder[0]).toBeLessThan(
      confirmed.privy.signRawHash.mock.invocationCallOrder[0] ?? 0,
    );
    expect(confirm).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "transaction",
        commandId: "c-2",
        commands: [mintOfferCommand()],
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) as unknown }),
    );
  });

  it("an app decline: 4001, prepared but nothing signed", async () => {
    const declined = await setup({
      confirm: async () => false,
    });
    const events: unknown[] = [];
    declined.provider.on("txChanged", (event) => events.push(event));
    await expect(
      declined.provider.request(prepareExecute({ commandId: "cmd-d" })),
    ).rejects.toMatchObject({
      code: 4001,
      data: { commandId: "cmd-d", submitted: false },
    });
    // Approval follows prepare, so the user approves the exact prepared operation.
    expect(declined.ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
    expect(declined.privy.signRawHash).not.toHaveBeenCalled();
    expect(
      declined.ledger.mocks.executeSubmissionAndWait,
    ).not.toHaveBeenCalled();
    expect(events).toEqual([
      { status: "pending", commandId: "cmd-d" },
      {
        status: "failed",
        commandId: "cmd-d",
        error: {
          code: 4001,
          message: "The user did not approve the Canton request.",
          data: { commandId: "cmd-d", submitted: false },
        },
      },
    ]);
  });

  it("Privy MFA cancel: 4001, prepared but not executed", async () => {
    const rejected = await setup();
    const events: unknown[] = [];
    rejected.provider.on("txChanged", (event) => events.push(event));
    rejected.privy.signRawHash.mockRejectedValueOnce(reactAuthMfaCanceled());
    await expect(
      rejected.provider.request(prepareExecute({ commandId: "cmd-r" })),
    ).rejects.toMatchObject({ code: 4001 });
    expect(rejected.ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
    expect(
      rejected.ledger.mocks.executeSubmissionAndWait,
    ).not.toHaveBeenCalled();
    expect(events).toEqual([
      { status: "pending", commandId: "cmd-r" },
      {
        status: "failed",
        commandId: "cmd-r",
        error: expect.objectContaining({
          code: 4001,
          data: { commandId: "cmd-r", submitted: false },
        }) as unknown,
      },
    ]);
  });

  describe("declines, by code (never by message)", () => {
    it.each(PRIVY_DECLINES)(
      "%s: a transaction is 4001, prepared, never executed",
      async (_name, make) => {
        const { provider, ledger, privy } = await setup();
        privy.signRawHash.mockRejectedValueOnce(make());
        const error: unknown = await provider
          .request(prepareExecute({ commandId: "cmd-decline" }))
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({
          code: 4001,
          data: { commandId: "cmd-decline", submitted: false },
        });
        expect(isCantonPrivyUserRejection(error)).toBe(true);
        expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
        expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
      },
    );

    it.each(PRIVY_FAILURES)(
      "%s: a transaction is -32000 not submitted with its Privy code, not the user declining",
      async (_name, make, code) => {
        const { provider, ledger, privy } = await setup();
        privy.signRawHash.mockRejectedValueOnce(make());
        const error: unknown = await provider
          .request(prepareExecute({ commandId: "cmd-fail" }))
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({
          code: -32000,
          data: {
            commandId: "cmd-fail",
            submitted: false,
            backendCode: code,
          },
        });
        if (code === "PRIVY_RATE_LIMITED") {
          expect(error).toMatchObject({
            category: "rate-limited",
            retryAfterMs: 20_000,
          });
        }
        expect(toCantonPrivyError(error)).toMatchObject({
          code,
          outcome: "not-submitted",
          // The source's retryability survives the wire (a timed-out MFA may be retried, max attempts not).
          retryable: classifyPrivySignFailure(make()).retryable,
        });
        expect(isCantonPrivyUserRejection(error)).toBe(false);
        expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
        expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
      },
    );

    it.each(PRIVY_DECLINES)("%s: a message is 4001", async (_name, make) => {
      const { key, provider, privy } = await setup();
      privy.signRawHash.mockRejectedValueOnce(make());
      const error: unknown = await provider
        .request({
          method: "signMessage",
          params: { message: ownershipMessage(key.partyId) },
        })
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({ code: 4001 });
      expect(isCantonPrivyUserRejection(error)).toBe(true);
    });

    it.each(PRIVY_FAILURES)(
      "%s: a message is -32603 (or -32000 with its Privy code), not the user declining",
      async (_name, make, code) => {
        const { key, provider, privy } = await setup();
        privy.signRawHash.mockRejectedValueOnce(make());
        const error: unknown = await provider
          .request({
            method: "signMessage",
            params: { message: ownershipMessage(key.partyId) },
          })
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject(
          code === "PRIVY_SIGNING_FAILED"
            ? { code: -32603, data: { submitted: false, backendCode: code } }
            : { code: -32000, data: { backendCode: code } },
        );
        if (code === "PRIVY_RATE_LIMITED") {
          expect(error).toMatchObject({
            category: "rate-limited",
            retryAfterMs: 20_000,
          });
        }
        expect(toCantonPrivyError(error)).toMatchObject({
          code,
          outcome: "not-submitted",
          retryable: classifyPrivySignFailure(make()).retryable,
        });
        expect(isCantonPrivyUserRejection(error)).toBe(false);
      },
    );

    it.each([
      ["mfa_timeout", true],
      ["missing_or_invalid_mfa", true],
      ["mfa_verification_max_attempts_reached", false],
    ] as const)(
      "%s keeps retryable %s through the provider and toCantonPrivyError",
      async (type, retryable) => {
        const { key, provider, privy } = await setup();
        for (const request of [
          prepareExecute({ commandId: `cmd-${type}` }),
          {
            method: "signMessage",
            params: { message: ownershipMessage(key.partyId) },
          },
        ] as const) {
          privy.signRawHash.mockRejectedValueOnce(
            Object.assign(new Error("MFA"), { type }),
          );
          const error: unknown = await provider
            .request(request)
            .catch((caught: unknown) => caught);
          expect(toCantonPrivyError(error)).toMatchObject({
            code: "PRIVY_MFA_FAILED",
            retryable,
          });
        }
      },
    );

    it("returns a message signature only when canton-protocol verifies it against the wallet key", async () => {
      const other = await createKey("mallory");
      const { key, provider, privy } = await setup();
      const message = ownershipMessage(key.partyId);
      const bytes = new TextEncoder().encode(message);
      // Another key's signature over the same bytes.
      privy.signRawHash.mockResolvedValueOnce({
        signature: `0x${Buffer.from(await other.sign(bytes)).toString("hex")}`,
      });
      await expect(
        provider.request({ method: "signMessage", params: { message } }),
      ).rejects.toMatchObject({
        code: -32603,
        message: "Privy returned a signature that does not match the wallet.",
      });
      // A verify that answers something other than true is never valid.
      const subtle = globalThis.crypto.subtle;
      const odd = vi
        .spyOn(subtle, "verify")
        .mockImplementation(() => Promise.resolve(1 as unknown as boolean));
      try {
        await expect(
          provider.request({ method: "signMessage", params: { message } }),
        ).rejects.toMatchObject({ code: -32603 });
      } finally {
        odd.mockRestore();
      }
      // A platform without WebCrypto Ed25519: canton-protocol verifies with @noble/curves, so another key's signature
      // is still refused and the wallet's own is accepted.
      const spy = vi
        .spyOn(subtle, "verify")
        .mockImplementation(() =>
          Promise.reject(new DOMException("no Ed25519", "NotSupportedError")),
        );
      try {
        privy.signRawHash.mockResolvedValueOnce({
          signature: `0x${Buffer.from(await other.sign(bytes)).toString("hex")}`,
        });
        await expect(
          provider.request({ method: "signMessage", params: { message } }),
        ).rejects.toMatchObject({ code: -32603 });
        await expect(
          provider.request({ method: "signMessage", params: { message } }),
        ).resolves.toMatchObject({ signature: expect.any(String) as unknown });
      } finally {
        spy.mockRestore();
      }
      await expect(
        provider.request({ method: "signMessage", params: { message } }),
      ).resolves.toMatchObject({ signature: expect.any(String) as unknown });
    });

    it("never copies Privy's error message onto the wire", async () => {
      const { provider, privy } = await setup();
      privy.signRawHash.mockRejectedValueOnce(
        Object.assign(new Error("secret-token-abc"), { code: "mfa_canceled" }),
      );
      const error: unknown = await provider
        .request(prepareExecute({ commandId: "cmd-leak" }))
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({ code: 4001 });
      expect(JSON.stringify(toSafeCantonPrivyError(error))).not.toContain(
        "secret-token-abc",
      );
      expect((error as Error).message).not.toContain("secret-token-abc");
    });

    it.each([
      ["undefined", undefined],
      ["the string 'true'", "true"],
      ["the number 1", 1],
      ["an object", { approved: true }],
    ])(
      "appConfirm resolving %s is a failure, not a decline, and nothing is signed",
      async (_name, value) => {
        const { provider, ledger, privy } = await setup({
          confirm: (async () => value) as unknown as CantonPrivyAppConfirm,
        });
        const error: unknown = await provider
          .request(prepareExecute({ commandId: "cmd-odd" }))
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({
          code: -32000,
          data: { commandId: "cmd-odd", submitted: false },
        });
        expect(isCantonPrivyUserRejection(error)).toBe(false);
        expect(privy.signRawHash).not.toHaveBeenCalled();
        expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
      },
    );
  });

  it("reports a confirm that throws as a failure, not as the user declining", async () => {
    const { provider, ledger, privy } = await setup({
      confirm: async () => {
        throw new Error("modal failed to render");
      },
    });
    await expect(provider.request(prepareExecute())).rejects.toMatchObject({
      code: -32000,
      data: { submitted: false },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
    expect(privy.signRawHash).not.toHaveBeenCalled();
    await expect(
      provider.request({
        method: "signMessage",
        params: { message: "x".repeat(80) },
      }),
    ).rejects.toMatchObject({ code: -32603 });
    expect(privy.signRawHash).not.toHaveBeenCalled();
  });

  it("keeps what threw as a local cause, on no event and in no JSON", async () => {
    const thrown = new TypeError("secret-token-123");
    const { key, provider, privy } = await setup({
      confirm: async () => {
        throw thrown;
      },
    });
    const events: unknown[] = [];
    provider.on("txChanged", (event) => events.push(event));
    provider.on("messageSignature", (event) => events.push(event));
    for (const request of [
      prepareExecute({ commandId: "cmd-cause" }),
      {
        method: "signMessage",
        params: { message: ownershipMessage(key.partyId) },
      },
    ]) {
      const error = (await provider
        .request(request)
        .catch((caught: unknown) => caught)) as CantonProviderError;
      expect(error).toMatchObject({
        message: "The app's confirmation failed; nothing was signed.",
        data: { submitted: false, backendCode: "PRIVY_SIGNING_FAILED" },
      });
      // The provider's error, then the SDK's, then what the app threw.
      expect((error.cause as Error).cause).toBe(thrown);
      expect(Object.keys(error)).not.toContain("cause");
      expect(JSON.stringify(error)).not.toContain("secret-token-123");
      expect(toCantonPrivyError(error)).toMatchObject({
        code: "PRIVY_SIGNING_FAILED",
        outcome: "not-submitted",
      });
    }
    expect(events).toHaveLength(4);
    for (const event of events) {
      expect(JSON.stringify(event)).not.toContain("secret-token-123");
      expect(event).not.toHaveProperty("error.cause");
    }
    expect(privy.signRawHash).not.toHaveBeenCalled();
  });

  it("restores a signing timeout and a bad signature as their own codes", async () => {
    const slow = await setup({ signingTimeoutMs: 20 });
    slow.privy.signRawHash.mockImplementationOnce(
      () => new Promise(() => undefined),
    );
    const timedOut: unknown = await slow.provider
      .request(prepareExecute())
      .catch((error: unknown) => error);
    expect(timedOut).toMatchObject({
      code: -32000,
      category: "timeout",
      data: { submitted: false, backendCode: "SIGNING_TIMEOUT" },
    });
    expect(toCantonPrivyError(timedOut)).toMatchObject({
      code: "SIGNING_TIMEOUT",
      category: "timeout",
      outcome: "not-submitted",
      retryable: true,
    });
    slow.privy.signRawHash.mockResolvedValueOnce({
      signature: `0x${"00".repeat(64)}`,
    });
    const invalid: unknown = await slow.provider
      .request(prepareExecute())
      .catch((error: unknown) => error);
    expect(toCantonPrivyError(invalid)).toMatchObject({
      code: "PRIVY_SIGNATURE_INVALID",
      category: "integrity",
      outcome: "not-submitted",
      retryable: false,
    });
    expect(slow.ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("reports a command too large to show as a bad request, never as the user declining", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const shown = vi.fn();
    queue.subscribe(shown);
    const { key, provider, privy } = await setup({
      confirm: queue.confirm,
      authorizeCommand: () => true,
    });
    const error: unknown = await provider
      .request(
        prepareExecute({
          commandId: "cmd-large",
          commands: [
            {
              CreateCommand: {
                templateId: "#bond:Bond:Terms",
                createArguments: {
                  issuer: key.partyId,
                  terms: "x".repeat(17_000),
                },
              },
            },
          ],
        }),
      )
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: -32602,
      message: expect.stringMatching(/too large to show in full/u) as unknown,
      data: { commandId: "cmd-large", submitted: false },
    });
    expect(isCantonPrivyUserRejection(error)).toBe(false);
    expect(toCantonPrivyError(error)).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
    });
    expect(shown).not.toHaveBeenCalled();
    expect(privy.signRawHash).not.toHaveBeenCalled();
  });

  it("prepares, shows and executes 32 commands, and refuses them all when the policy denies one", async () => {
    const contractIds = Array.from(
      { length: MAX_COMMANDS_PER_SUBMISSION },
      (_, index) => `00c${index.toString(16).padStart(2, "0")}`,
    );
    const commands = contractIds.map((id) => mintOfferCommand(id));
    const shown: string[] = [];
    const confirm: CantonPrivyAppConfirm = async (intent) => {
      shown.push(describeCantonPrivySigningIntent(intent).description);
      return true;
    };
    const allowed = await setup({ confirm, authorizeCommand: () => true });
    await expect(
      allowed.provider.request(prepareExecute({ commands })),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    expect(allowed.ledger.mocks.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ commands }),
    );
    expect(allowed.ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(
      1,
    );
    expect(shown).toHaveLength(1);
    contractIds.forEach((id, index) => {
      expect(shown[0]).toContain(`Command ${String(index + 1)} of 32`);
      expect(shown[0]).toContain(id);
    });

    // The last command alone is denied: the whole submission is, before the ledger or the user.
    const denied = await setup({
      confirm,
      authorizeCommand: ({ command }) =>
        command.ExerciseCommand?.["contractId"] !== contractIds.at(-1),
    });
    await expect(
      denied.provider.request(prepareExecute({ commands })),
    ).rejects.toMatchObject({ data: { submitted: false } });
    expect(denied.ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
    expect(shown).toHaveLength(1);
  });

  it("two providers on one confirm queue: the second waits for the first, and both execute", async () => {
    const queue = createCantonPrivyConfirmQueue();
    const shown: string[] = [];
    queue.subscribe(() => {
      const open = queue.getSnapshot();
      if (open === null) return;
      if (open.intent?.kind === "transaction") {
        shown.push(open.intent.commandId);
      }
      // The user reads it, then approves.
      setTimeout(() => queue.settle(open.id, true), 5);
    });
    const first = await setup({ confirm: queue.confirm });
    const second = await setup({ confirm: queue.confirm });
    await expect(
      Promise.all([
        first.provider.request(prepareExecute({ commandId: "cmd-1" })),
        second.provider.request(prepareExecute({ commandId: "cmd-2" })),
      ]),
    ).resolves.toMatchObject([
      { tx: { status: "executed", commandId: "cmd-1" } },
      { tx: { status: "executed", commandId: "cmd-2" } },
    ]);
    expect([...shown].sort()).toEqual(["cmd-1", "cmd-2"]);
  });

  it("validates params: 1 to 32 commands, its own party", async () => {
    const other = await createKey("bob");
    let release: ((value: boolean) => void) | undefined;
    const { provider } = await setup({
      confirm: () =>
        new Promise<boolean>((resolve) => {
          release = resolve;
        }),
    });
    for (const commands of [
      [],
      Array.from({ length: MAX_COMMANDS_PER_SUBMISSION + 1 }, (_, index) =>
        mintOfferCommand(`00b${index}`),
      ),
      [mintOfferCommand(), {}],
      [{ ...mintOfferCommand(), CreateCommand: {} }],
      "not a list",
    ]) {
      await expect(
        provider.request({
          method: "prepareExecuteAndWait",
          params: { commands },
        }),
      ).rejects.toMatchObject({ code: -32602, data: { submitted: false } });
    }
    await expect(
      provider.request(prepareExecute({ actAs: [other.partyId] })),
    ).rejects.toMatchObject({ code: -32602 });
    await expect(
      provider.request(prepareExecute({ readAs: [other.partyId] })),
    ).rejects.toMatchObject({ code: -32602 });
    await expect(
      provider.request(prepareExecute({ unknown: true })),
    ).rejects.toMatchObject({ code: -32602 });
    await expect(
      provider.request(
        prepareExecute({ disclosedContracts: [{ createdEventBlob: "AAAA" }] }),
      ),
    ).rejects.toMatchObject({ code: -32602 });
    await expect(
      provider.request({ method: "prepareExecute", params: {} }),
    ).rejects.toMatchObject({ code: -32602, data: { submitted: false } });
    expect(release).toBeUndefined();
  });

  it("prepares several commands as one transaction, in order", async () => {
    const { key, provider, ledger } = await setup();
    const commands = [
      mintOfferCommand(
        "00a000000000000000000000000000000000000000000000000000000000000000",
      ),
      mintOfferCommand(
        "00b000000000000000000000000000000000000000000000000000000000000000",
      ),
    ];
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commandId: "cmd-two", commands },
      }),
    ).resolves.toMatchObject({
      tx: { status: "executed", commandId: "cmd-two" },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({
        partyId: key.partyId,
        commandId: "cmd-two",
        commands,
      }),
    );
  });

  it("prepareExecute answers null at once and delivers the outcome through txChanged, executing once", async () => {
    let approve: ((value: boolean) => void) | undefined;
    const { key, provider, ledger, privy } = await setup({
      confirm: () =>
        new Promise<boolean>((resolve) => {
          approve = resolve;
        }),
    });
    const events: Cip103TxChangedEvent[] = [];
    const done = new Promise<Cip103TxChangedEvent>((resolve) => {
      provider.on("txChanged", (event) => {
        events.push(event);
        if (event.status === "executed" || event.status === "failed") {
          resolve(event);
        }
      });
    });
    await expect(
      provider.request({
        method: "prepareExecute",
        params: { commandId: "cmd-async", commands: [mintOfferCommand()] },
      }),
    ).resolves.toBeNull();
    // Answered before anyone approved anything.
    expect(events).toEqual([{ status: "pending", commandId: "cmd-async" }]);
    await vi.waitFor(() => expect(approve).toBeDefined());
    approve?.(true);
    await expect(done).resolves.toEqual({
      status: "executed",
      commandId: "cmd-async",
      payload: { updateId: "update-1", completionOffset: 42 },
    });
    expect(events.map((event) => event.status)).toEqual([
      "pending",
      "signed",
      "executed",
    ]);
    expect(events[1]).toMatchObject({
      payload: {
        signedBy: fingerprintEd25519PublicKey(key.publicKeyDer),
        party: key.partyId,
      },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
    expect(privy.signRawHash).toHaveBeenCalledTimes(1);
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("prepareExecute reports every failure as a failed txChanged with its CIP-0103 error", async () => {
    const outcome = (provider: Awaited<ReturnType<typeof setup>>["provider"]) =>
      new Promise<Cip103TxChangedEvent>((resolve) => {
        provider.on("txChanged", (event) => {
          if (event.status === "executed" || event.status === "failed") {
            resolve(event);
          }
        });
      });
    const declined = await setup({ confirm: async () => false });
    const declinedOutcome = outcome(declined.provider);
    await expect(
      declined.provider.request({
        method: "prepareExecute",
        params: { commandId: "cmd-no", commands: [mintOfferCommand()] },
      }),
    ).resolves.toBeNull();
    await expect(declinedOutcome).resolves.toEqual({
      status: "failed",
      commandId: "cmd-no",
      error: {
        code: 4001,
        message: "The user did not approve the Canton request.",
        data: { commandId: "cmd-no", submitted: false },
      },
    });
    expect(
      declined.ledger.mocks.executeSubmissionAndWait,
    ).not.toHaveBeenCalled();

    // An unknown outcome is a failed event too (the request has no other channel), with -32002: do not resubmit.
    const lost = await setup({
      hook: async (op, _body, forward) =>
        op === "execute"
          ? Promise.reject(new TypeError("Failed to fetch"))
          : forward(),
    });
    const lostOutcome = outcome(lost.provider);
    await lost.provider.request({
      method: "prepareExecute",
      params: { commandId: "cmd-lost", commands: [mintOfferCommand()] },
    });
    await expect(lostOutcome).resolves.toMatchObject({
      status: "failed",
      commandId: "cmd-lost",
      error: { code: -32002, data: { commandId: "cmd-lost" } },
    });

    // Invalid params are refused by the request itself, with no event.
    const { provider } = await setup();
    const events: unknown[] = [];
    provider.on("txChanged", (event) => events.push(event));
    await expect(
      provider.request({ method: "prepareExecute", params: { commands: [] } }),
    ).rejects.toMatchObject({ code: -32602, data: { submitted: false } });
    expect(events).toEqual([]);
    // The three events DA lists as methods are events only.
    for (const method of ["txChanged", "accountsChanged", "messageSignature"]) {
      await expect(provider.request({ method })).rejects.toMatchObject({
        code: 4200,
        message: expect.stringMatching(/is an event/u) as unknown,
      });
    }
  });

  it("queues approval requests in order instead of refusing them, and bounds the line", async () => {
    const releases: ((value: boolean) => void)[] = [];
    const { provider, ledger } = await setup({
      confirm: () =>
        new Promise<boolean>((resolve) => {
          releases.push(resolve);
        }),
    });
    const first = provider.request(prepareExecute({ commandId: "q-0" }));
    const queued = Array.from({ length: CIP103_MAX_QUEUED_REQUESTS }, (_, n) =>
      provider.request(prepareExecute({ commandId: `q-${String(n + 1)}` })),
    );
    // The line is full: one more is refused at once, before anything was prepared.
    await expect(
      provider.request(prepareExecute({ commandId: "q-over" })),
    ).rejects.toMatchObject({
      code: -32005,
      data: { commandId: "q-over", submitted: false },
    });
    await expect(
      provider.request({
        method: "signMessage",
        params: { message: "x".repeat(80) },
      }),
    ).rejects.toMatchObject({ code: -32005, data: { submitted: false } });
    // One at a time: the next is prepared only once the one before it is done.
    for (let index = 0; index <= CIP103_MAX_QUEUED_REQUESTS; index += 1) {
      await vi.waitFor(() => expect(releases).toHaveLength(index + 1));
      expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(index + 1);
      expect(
        ledger.mocks.prepareSubmission.mock.calls[index]?.[0],
      ).toMatchObject({ commandId: `q-${String(index)}` });
      releases[index]?.(true);
    }
    await expect(first).resolves.toMatchObject({ tx: { commandId: "q-0" } });
    await expect(Promise.all(queued)).resolves.toHaveLength(
      CIP103_MAX_QUEUED_REQUESTS,
    );
  });

  it("refuses what waits in line when the provider disconnects, as not submitted", async () => {
    let release: ((value: boolean) => void) | undefined;
    const { provider, ledger } = await setup({
      confirm: () =>
        new Promise<boolean>((resolve) => {
          release = resolve;
        }),
    });
    const events: unknown[] = [];
    provider.on("txChanged", (event) => events.push(event));
    const first = provider.request(prepareExecute({ commandId: "d-0" }));
    const waiting = provider.request(prepareExecute({ commandId: "d-1" }));
    await vi.waitFor(() => expect(release).toBeDefined());
    await provider.request({ method: "disconnect" });
    await expect(first).rejects.toMatchObject({
      code: 4900,
      data: { commandId: "d-0", submitted: false },
    });
    await expect(waiting).rejects.toMatchObject({
      code: 4900,
      data: { commandId: "d-1", submitted: false },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
    expect(events).toContainEqual({
      status: "failed",
      commandId: "d-1",
      error: expect.objectContaining({ code: 4900 }) as unknown,
    });
    // Disconnected: refused at once.
    await expect(provider.request(prepareExecute())).rejects.toMatchObject({
      code: 4900,
      data: { submitted: false },
    });
  });

  it("refuses, as not submitted, a request whose turn came just before a disconnect", async () => {
    const prepared: string[] = [];
    const { provider, ledger, privy } = await setup({
      hook: (op, body, forward) => {
        if (op !== "prepare") return forward();
        const commandId = String(
          (body["params"] as Record<string, unknown> | undefined)?.[
            "commandId"
          ] ?? "",
        );
        prepared.push(commandId);
        return commandId === "t-0"
          ? Promise.reject(new TypeError("Failed to fetch"))
          : forward();
      },
    });
    // The head request's `failed` event queues a disconnect: it runs after the head hands its turn to t-1 and before
    // t-1 resumes, so t-1 is neither waiting in line nor tracked yet.
    provider.on("txChanged", (event) => {
      const { status, commandId } = event as {
        status: string;
        commandId: string;
      };
      if (status === "failed" && commandId === "t-0") {
        queueMicrotask(() => {
          void provider.request({ method: "disconnect" });
        });
      }
    });
    const head = provider.request(prepareExecute({ commandId: "t-0" }));
    const next = provider.request(prepareExecute({ commandId: "t-1" }));
    await expect(head).rejects.toMatchObject({
      data: { commandId: "t-0", submitted: false },
    });
    await expect(next).rejects.toMatchObject({
      code: 4900,
      data: { commandId: "t-1", submitted: false },
    });
    expect(prepared).toEqual(["t-0"]);
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
    expect(privy.calls).toHaveLength(0);
  });

  it("refuses a turn granted before a disconnect even after a reconnect", async () => {
    const { provider, ledger } = await setup();
    // A synchronous `pending` listener disconnects and reconnects before the request resumes on its turn.
    provider.on("txChanged", (event) => {
      if ((event as { status: string }).status === "pending") {
        void provider.request({ method: "disconnect" });
        void provider.request({ method: "connect" });
      }
    });
    await expect(
      provider.request(prepareExecute({ commandId: "r-0" })),
    ).rejects.toMatchObject({
      code: 4900,
      data: { commandId: "r-0", submitted: false },
    });
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
  });

  it("signs no message whose turn came just before a disconnect", async () => {
    const { key, provider, privy } = await setup();
    provider.on("messageSignature", (event) => {
      if ((event as { status: string }).status === "pending") {
        void provider.request({ method: "disconnect" });
      }
    });
    await expect(
      provider.request({
        method: "signMessage",
        params: { message: ownershipMessage(key.partyId) },
      }),
    ).rejects.toMatchObject({ code: 4900 });
    expect(privy.calls).toHaveLength(0);
  });

  it("signs nothing when the backend returns a different operation", async () => {
    const other = await createKey("bob");
    const changes: Record<string, unknown>[] = [
      { partyId: other.partyId },
      { publicKeyDer: other.publicKeyDer },
      { audience: "another-audience" },
      { requestId: "another-command" },
    ];
    for (const change of changes) {
      const { provider, privy } = await setup({
        client: (inner) => ({
          async call(op, account, params, callOptions) {
            const result = await inner.call(op, account, params, callOptions);
            return (
              op === "prepare"
                ? { ...(result as Record<string, unknown>), ...change }
                : result
            ) as never;
          },
        }),
      });
      await expect(
        provider.request(prepareExecute({ commandId: "cmd-x" })),
      ).rejects.toMatchObject({
        code: -32000,
        data: { commandId: "cmd-x", submitted: false },
      });
      expect(privy.signRawHash).not.toHaveBeenCalled();
    }
  });

  it("refuses a prepared operation with a field it does not know before asking the user", async () => {
    const confirm = vi.fn(APPROVE);
    const { provider, privy, ledger } = await setup({
      confirm,
      client: (inner) => ({
        async call(op, account, params, callOptions) {
          const result = await inner.call(op, account, params, callOptions);
          return (
            op === "prepare"
              ? { ...(result as Record<string, unknown>), later: "field" }
              : result
          ) as never;
        },
      }),
    });
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-later" })),
    ).rejects.toMatchObject({
      code: -32000,
      data: { submitted: false },
    });
    expect(confirm).not.toHaveBeenCalled();
    expect(privy.signRawHash).not.toHaveBeenCalled();
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("reports any failure before submission with a not-submitted code", async () => {
    const { provider, privy } = await setup({ signingTimeoutMs: 20 });
    privy.signRawHash.mockImplementationOnce(
      () => new Promise(() => undefined),
    );
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-t" })),
    ).rejects.toMatchObject({
      code: -32000,
      data: { commandId: "cmd-t", submitted: false },
    });

    // The backend's prepare fails (ledger HTTP 500, rate limit, unreachable): nothing exists to resubmit.
    const ledger = createLedger();
    ledger.mocks.prepareSubmission.mockRejectedValueOnce({ status: 500 });
    ledger.mocks.prepareSubmission.mockRejectedValueOnce({ status: 429 });
    const failing = await setup({ ledger });
    await expect(
      failing.provider.request(prepareExecute({ commandId: "cmd-500" })),
    ).rejects.toMatchObject({
      code: -32000,
      data: { commandId: "cmd-500", submitted: false, backendCode: -32603 },
    });
    await expect(
      failing.provider.request(prepareExecute({ commandId: "cmd-429" })),
    ).rejects.toMatchObject({
      code: -32000,
      data: { submitted: false, backendCode: -32005 },
    });
    const unreachable = await setup({
      hook: () => Promise.reject(new TypeError("Failed to fetch")),
    });
    await expect(
      unreachable.provider.request(prepareExecute()),
    ).rejects.toMatchObject({ code: -32000, data: { submitted: false } });
  });

  it("reads a timed-out prepare or read as TRANSPORT_FAILED, retryable, and a timed-out execute as outcome unknown", async () => {
    const hang = (on: string, timeoutMs = 20) =>
      setup({
        timeoutMs,
        hook: (op, _body, forward) =>
          op === on ? new Promise<Response>(() => undefined) : forward(),
      });
    const transportFailed = {
      code: "TRANSPORT_FAILED",
      category: "timeout",
      outcome: "not-submitted",
      retryable: true,
    };

    const prepare = await hang("prepare");
    const prepareError = await prepare.provider
      .request(prepareExecute({ commandId: "cmd-pt" }))
      .catch((e: unknown) => e);
    expect(prepareError).toMatchObject({
      code: -32000,
      data: { commandId: "cmd-pt", submitted: false, transport: "timeout" },
    });
    expect(toCantonPrivyError(prepareError)).toMatchObject(transportFailed);
    expect(prepare.privy.signRawHash).not.toHaveBeenCalled();

    const read = await hang("ledgerApi");
    const readError = await read.provider
      .request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
      })
      .catch((e: unknown) => e);
    expect(readError).toMatchObject({
      code: -32603,
      data: { submitted: false, transport: "timeout" },
    });
    expect(toCantonPrivyError(readError)).toMatchObject(transportFailed);

    // Its real prepare must finish inside the timeout, on a busy machine too.
    const execute = await hang("execute", 1_000);
    const executeError = await execute.provider
      .request(prepareExecute({ commandId: "cmd-et" }))
      .catch((e: unknown) => e);
    expect(executeError).toMatchObject({
      code: -32002,
      data: { commandId: "cmd-et" },
    });
    expect(toCantonPrivyError(executeError)).toMatchObject({
      code: "LEDGER_OUTCOME_UNKNOWN",
      outcome: "unknown",
      retryable: false,
    });
  });

  it("reports an execute refused before the ledger as not submitted", async () => {
    const tamper = (field: string, value: (old: string) => string) =>
      setup({
        hook: async (op, body, forward) => {
          if (op === "execute") {
            const params = body["params"] as Record<string, string>;
            params[field] = value(params[field] ?? "");
          }
          return forward();
        },
      });
    const badSignature = await tamper("signatureBase64", () =>
      bytesToBase64(new Uint8Array(64)),
    );
    await expect(
      badSignature.provider.request(prepareExecute({ commandId: "cmd-s" })),
    ).rejects.toMatchObject({
      code: -32000,
      data: { commandId: "cmd-s", submitted: false, backendCode: -32602 },
    });
    const badToken = await tamper(
      "bindingToken",
      (token) =>
        `${token.slice(0, 10)}${token[10] === "A" ? "B" : "A"}${token.slice(11)}`,
    );
    await expect(
      badToken.provider.request(prepareExecute()),
    ).rejects.toMatchObject({
      code: -32000,
      data: { submitted: false, backendCode: 4100 },
    });
    for (const { ledger } of [badSignature, badToken]) {
      expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    }
  });

  it.each([
    [429, "rate-limited", "RATE_LIMITED", true],
    [502, "unknown", "BACKEND_REFUSED", false],
  ] as const)(
    "keeps what a prepare's bare HTTP %s says, rather than invalid input",
    async (status, category, code, retryable) => {
      const { provider } = await setup({
        hook: async (op, _body, forward) =>
          op === "prepare" ? new Response("oops", { status }) : forward(),
      });
      const error: unknown = await provider
        .request(prepareExecute())
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: -32000,
        category,
        outcome: "not-submitted",
      });
      expect(toCantonPrivyError(error)).toMatchObject({
        code,
        category,
        retryable,
      });
    },
  );

  it("keeps retryAfterMs on an execute refused by a rate limit, as at prepare", async () => {
    const limited = (on: string) =>
      setup({
        hook: async (op, _body, forward) =>
          op === on
            ? Response.json(
                {
                  error: {
                    code: -32005,
                    message: "Too many requests; try again in a minute.",
                    data: {
                      submitted: false,
                      category: "rate-limited",
                      retryAfterMs: 60_000,
                    },
                  },
                },
                { status: 429 },
              )
            : forward(),
      });
    for (const op of ["prepare", "execute"]) {
      const { provider, ledger } = await limited(op);
      const error: unknown = await provider
        .request(prepareExecute({ commandId: "cmd-r" }))
        .catch((caught: unknown) => caught);
      expect(error, op).toMatchObject({
        code: -32000,
        category: "rate-limited",
        retryAfterMs: 60_000,
        data: {
          commandId: "cmd-r",
          submitted: false,
          backendCode: -32005,
          retryAfterMs: 60_000,
        },
      });
      expect(toCantonPrivyError(error), op).toMatchObject({
        code: "RATE_LIMITED",
        outcome: "not-submitted",
        retryable: true,
        retryAfterMs: 60_000,
      });
      expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    }
  });

  /** The backend answering `op` with `error`, as it would over HTTP; the other operations run. */
  const refusingAt = (op: string, error: Record<string, unknown>) =>
    setup({
      hook: async (called, _body, forward) =>
        called === op
          ? Response.json({ error: { message: "Refused.", ...error } })
          : forward(),
    });

  it.each([
    {
      backendCode: "HASHING_SCHEME_CHANGED",
      code: -32603,
      category: "conflict",
      sdk: { code: "BACKEND_REFUSED", retryable: false },
    },
    {
      backendCode: "EXTERNAL_CALL_REFUSED",
      code: -32000,
      category: "not-allowed",
      sdk: { code: "POLICY_DENIED", retryable: false },
    },
    {
      backendCode: "PRIVY_UNAVAILABLE",
      code: -32603,
      category: "unavailable",
      sdk: { code: "BACKEND_REFUSED", retryable: true },
    },
    {
      backendCode: "PRIVY_RATE_LIMITED",
      code: -32005,
      category: "rate-limited",
      sdk: { code: "PRIVY_RATE_LIMITED", retryable: true, retryAfterMs: 2_500 },
    },
    {
      backendCode: "POLICY_DENIED",
      code: -32000,
      category: "not-allowed",
      sdk: { code: "POLICY_DENIED", retryable: false },
    },
    {
      backendCode: "DISCLOSED_CONTRACT_REFUSED",
      code: -32000,
      category: "not-allowed",
      sdk: { code: "POLICY_DENIED", retryable: false },
    },
  ])(
    "passes on the backend's own $backendCode, at prepare and at execute",
    async ({ backendCode, code, category, sdk }) => {
      const delay =
        category === "rate-limited" ? { retryAfterMs: 2_500 } : undefined;
      for (const op of ["prepare", "execute"]) {
        const { provider, ledger } = await refusingAt(op, {
          code,
          data: { submitted: false, category, backendCode, ...delay },
        });
        const error: unknown = await provider
          .request(prepareExecute({ commandId: "cmd-named" }))
          .catch((caught: unknown) => caught);
        expect(error, op).toMatchObject({
          code: -32000,
          category,
          outcome: "not-submitted",
          data: { commandId: "cmd-named", submitted: false, backendCode },
        });
        expect(toCantonPrivyError(error), op).toMatchObject({
          ...sdk,
          category,
          outcome: "not-submitted",
          safeContext: { backendCode },
        });
        expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
      }
    },
  );

  it("passes on no other backendCode a backend sends, whatever it claims beside it", async () => {
    // Names of the browser's own failures would read as a declined MFA step or a retryable signing failure.
    for (const backendCode of [
      "PRIVY_MFA_REQUIRED",
      "SIGNING_TIMEOUT",
      "MANAGED_POLICY_DENIED",
      "token=secret-value",
      { nested: true },
    ]) {
      for (const [op, code, expected] of [
        ["prepare", -32000, undefined],
        ["prepare", -32603, -32603],
        ["execute", -32000, -32000],
        ["execute", -32603, -32603],
      ] as const) {
        const { provider } = await refusingAt(op, {
          code,
          data: { submitted: false, category: "conflict", backendCode },
        });
        const error: unknown = await provider
          .request(prepareExecute())
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({ code: -32000, data: {} });
        expect(
          (error as { data: Record<string, unknown> }).data["backendCode"],
        ).toBe(expected);
        expect(toCantonPrivyError(error)).toMatchObject({
          code: "BACKEND_REFUSED",
          retryable: false,
        });
      }
    }
  });

  it("never reads an unknown outcome as not submitted or retryable, whatever backendCode comes with it", async () => {
    for (const backendCode of [
      "PRIVY_UNAVAILABLE",
      "PRIVY_RATE_LIMITED",
      "HASHING_SCHEME_CHANGED",
      "EXTERNAL_CALL_REFUSED",
    ]) {
      for (const [code, submitted] of [
        [-32002, {}],
        [-32002, { submitted: false }],
        [-32603, {}],
        [-32005, {}],
      ] as const) {
        const { provider } = await refusingAt("execute", {
          code,
          data: { ...submitted, category: "unavailable", backendCode },
        });
        const error: unknown = await provider
          .request(prepareExecute())
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({ code: -32002, outcome: "unknown" });
        expect((error as { data: object }).data).not.toHaveProperty(
          "submitted",
        );
        expect(toCantonPrivyError(error)).toMatchObject({
          code: "LEDGER_OUTCOME_UNKNOWN",
          outcome: "unknown",
          retryable: false,
        });
      }
    }
  });

  it("refuses execute when a transport substitutes the prepared transaction", async () => {
    const other = await buildPreparedTransaction({
      partyId: "mallory::1220ab",
      commandId: "cmd-sub",
      note: "substituted",
    });
    const substitute = (mutate: (params: Record<string, unknown>) => void) =>
      setup({
        hook: async (op, body, forward) => {
          if (op === "execute")
            mutate(body["params"] as Record<string, unknown>);
          return forward();
        },
      });
    const swapped = await substitute((params) => {
      params["bindingToken"] = withPreparedTransaction(
        String(params["bindingToken"]),
        other.preparedTransaction,
      );
    });
    await expect(
      swapped.provider.request(prepareExecute({ commandId: "cmd-sub" })),
    ).rejects.toMatchObject({
      code: -32000,
      data: { commandId: "cmd-sub", submitted: false, backendCode: 4100 },
    });
    const added = await substitute((params) => {
      params["preparedTransaction"] = other.preparedTransaction;
    });
    await expect(
      added.provider.request(prepareExecute({ commandId: "cmd-sub" })),
    ).rejects.toMatchObject({
      code: -32000,
      data: { commandId: "cmd-sub", submitted: false, backendCode: -32602 },
    });
    for (const { privy, ledger } of [swapped, added]) {
      // The user signed the real hash once; nothing reached the ledger.
      expect(privy.signRawHash).toHaveBeenCalledTimes(1);
      expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    }
  });

  it("reports an operation that expired before execute as -32002, not as not submitted", async () => {
    let clock = Date.now();
    const { provider, ledger } = await setup({
      backendNow: () => clock,
      hook: async (op, _body, forward) => {
        if (op === "execute") clock += 6 * 60_000;
        return forward();
      },
    });
    const failure = await provider
      .request(prepareExecute({ commandId: "cmd-e" }))
      .then(
        () => undefined,
        (error: unknown) => error as CantonProviderError,
      );
    expect(failure).toMatchObject({
      code: -32002,
      data: { commandId: "cmd-e" },
    });
    expect(failure?.data?.["submitted"]).toBeUndefined();
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("marks parameter errors as not submitted", async () => {
    const other = await createKey("bob");
    const { provider, ledger } = await setup();
    for (const params of [
      { commands: [] },
      prepareExecute({ actAs: [other.partyId] }).params,
      prepareExecute({ commandId: " cmd-1" }).params,
      prepareExecute({ commandId: "cmd-1 " }).params,
      prepareExecute({ commandId: "cmd\n1" }).params,
    ]) {
      await expect(
        provider.request({ method: "prepareExecuteAndWait", params }),
        JSON.stringify(params),
      ).rejects.toMatchObject({ code: -32602, data: { submitted: false } });
    }
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
  });

  it("prepares the command as parsed, whatever the caller changes later", async () => {
    const command = mintOfferCommand();
    const body = command.ExerciseCommand as Record<string, unknown>;
    const preference = ["pkg-a"];
    let approved: CantonPrivySigningIntent | undefined;
    const authorizeCommand = vi.fn(acceptPreference(["pkg-a"]));
    const { provider, ledger } = await setup({
      authorizeCommand,
      confirm: async (request) => {
        body["choice"] = "Transfer";
        (body["choiceArgument"] as Record<string, unknown>)["amount"] = "1e9";
        preference[0] = "pkg-b";
        expect(Object.isFrozen(request)).toBe(true);
        if (request.kind === "transaction") {
          expect(Object.isFrozen(request.commands[0].ExerciseCommand)).toBe(
            true,
          );
        }
        approved = request;
        return true;
      },
    });
    await provider.request({
      method: "prepareExecuteAndWait",
      params: {
        commands: [command],
        packageIdSelectionPreference: preference,
      },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({
        commands: [mintOfferCommand()],
        packageIdSelectionPreference: ["pkg-a"],
      }),
    );
    // The approver and the backend's command policy see the same preference the ledger got.
    expect(approved).toMatchObject({
      kind: "transaction",
      packageIdSelectionPreference: ["pkg-a"],
    });
    expect(authorizeCommand).toHaveBeenCalledWith(
      expect.objectContaining({ packageIdSelectionPreference: ["pkg-a"] }),
    );

    // Values that are not plain JSON are refused rather than copied.
    for (const value of [undefined, () => 1, new Date(0), Number.NaN, 1n]) {
      await expect(
        provider.request({
          method: "prepareExecuteAndWait",
          params: {
            commands: [
              {
                ExerciseCommand: {
                  ...mintOfferCommand().ExerciseCommand,
                  value,
                },
              },
            ],
          },
        }),
      ).rejects.toMatchObject({ code: -32602 });
    }
  });

  it("refuses unreadable params as not submitted, and sends the preference it checked", async () => {
    const { provider, ledger } = await setup({
      authorizeCommand: acceptPreference(["pkg-a"]),
    });
    const throwing = { commands: [mintOfferCommand()] };
    Object.defineProperty(throwing, "commandId", {
      enumerable: true,
      get() {
        throw new Error("getter");
      },
    });
    await expect(
      provider.request({ method: "prepareExecuteAndWait", params: throwing }),
    ).rejects.toMatchObject({ code: -32602, data: { submitted: false } });
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();

    // A getter that answers differently on each read: the value checked is the value sent.
    let reads = 0;
    const preference: string[] = [];
    Object.defineProperty(preference, 0, {
      enumerable: true,
      get: () => (reads++ === 0 ? "pkg-a" : ""),
    });
    await provider.request({
      method: "prepareExecuteAndWait",
      params: {
        commands: [mintOfferCommand()],
        packageIdSelectionPreference: preference,
      },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ packageIdSelectionPreference: ["pkg-a"] }),
    );
  });

  it("keeps a __proto__ field as a field, so the approval sees what is signed", async () => {
    const raw = JSON.parse(
      `{"ExerciseCommand":{"templateId":"${MINT_OFFER}","contractId":"00d100000000000000000000000000000000000000000000000000000000000000","choice":"MintOffer_Accept","choiceArgument":{"__proto__":{"receiver":"Alice"},"extraArgs":{"context":{"values":{}},"meta":{"values":{}}}}}}`,
    ) as Cip103Command;
    let seen: Record<string, unknown> | undefined;
    const { provider, ledger } = await setup({
      // The token-wallet rules refuse the extra key; this checks the provider's copy, so allow it.
      authorizeCommand: () => true,
      confirm: async (request) => {
        if (request.kind === "transaction") {
          seen = (
            request.commands[0].ExerciseCommand as Record<string, unknown>
          )["choiceArgument"] as Record<string, unknown>;
        }
        return true;
      },
    });
    await provider.request({
      method: "prepareExecuteAndWait",
      params: { commands: [raw] },
    });
    expect(seen).toBeDefined();
    expect(Object.getPrototypeOf(seen)).toBe(Object.prototype);
    expect("receiver" in (seen ?? {})).toBe(false);
    expect(Object.keys(seen ?? {})).toContain("__proto__");
    const sent = ledger.mocks.prepareSubmission.mock.calls[0]?.[0];
    expect(JSON.stringify(sent?.commands)).toBe(JSON.stringify([raw]));
  });

  it("swallows a confirmation that rejects after disconnect won the race", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      let asked = false;
      const { provider } = await setup({
        confirm: (_request, { signal }) =>
          new Promise<boolean>((_resolve, reject) => {
            asked = true;
            signal.addEventListener("abort", () => {
              setTimeout(() => reject(new Error("modal torn down")), 0);
            });
          }),
      });
      const pending = provider.request(prepareExecute());
      await vi.waitFor(() => expect(asked).toBe(true));
      await provider.request({ method: "disconnect" });
      await expect(pending).rejects.toMatchObject({ code: 4900 });
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("swallows a Privy signature that rejects after disconnect won the race", async () => {
    // Promise.race already handles the losers, so this guards the explicit swallow in signWithPrivy against regressions
    // rather than failing without it.
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      const { provider, privy } = await setup();
      let rejectSigning: ((error: Error) => void) | undefined;
      privy.signRawHash.mockImplementationOnce(
        () =>
          new Promise<never>((_resolve, reject) => {
            rejectSigning = reject;
          }),
      );
      const pending = provider.request(prepareExecute());
      await vi.waitFor(() => expect(rejectSigning).toBeDefined());
      await provider.request({ method: "disconnect" });
      await expect(pending).rejects.toMatchObject({ code: 4900 });
      rejectSigning?.(new Error("Privy modal torn down"));
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("answers 4900, not submitted, when a 'signed' listener disconnects before execute is sent", async () => {
    const ops: string[] = [];
    const { provider, ledger } = await setup({
      hook: (op, _body, forward) => {
        ops.push(op);
        return forward();
      },
    });
    provider.on("txChanged", (event) => {
      if ((event as { status: string }).status === "signed") {
        void provider.request({ method: "disconnect" });
      }
    });
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-d" })),
    ).rejects.toMatchObject({
      code: 4900,
      data: { commandId: "cmd-d", submitted: false },
    });
    expect(ops).toEqual(["prepare"]);
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("answers 4900, not submitted, for a disconnect while the fetch client awaits execute's headers", async () => {
    const ops: string[] = [];
    let headerCalls = 0;
    let disconnect: () => unknown = () => undefined;
    const { provider, ledger } = await setup({
      hook: (op, _body, forward) => {
        ops.push(op);
        return forward();
      },
      // The second call is execute's: disconnect before fetch is called.
      getHeaders: async () => {
        headerCalls += 1;
        if (headerCalls === 2) disconnect();
        return {};
      },
    });
    disconnect = () => provider.request({ method: "disconnect" });
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-h" })),
    ).rejects.toMatchObject({
      code: 4900,
      data: { commandId: "cmd-h", submitted: false },
    });
    expect(headerCalls).toBe(2);
    expect(ops).toEqual(["prepare"]);
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("answers -32000, not submitted, when execute's headers fail before fetch is called", async () => {
    const ops: string[] = [];
    let headerCalls = 0;
    const { provider, ledger } = await setup({
      hook: (op, _body, forward) => {
        ops.push(op);
        return forward();
      },
      getHeaders: async () => {
        headerCalls += 1;
        if (headerCalls === 2) throw new Error("token refresh failed");
        return {};
      },
    });
    const error: unknown = await provider
      .request(prepareExecute({ commandId: "cmd-g" }))
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: -32000,
      data: { commandId: "cmd-g", submitted: false, transport: "network" },
    });
    expect(toCantonPrivyError(error)).toMatchObject({
      code: "TRANSPORT_FAILED",
      outcome: "not-submitted",
      retryable: true,
    });
    expect(ops).toEqual(["prepare"]);
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("answers -32000, not submitted, when execute's headers outlive timeoutMs", async () => {
    let headerCalls = 0;
    const { provider, ledger } = await setup({
      timeoutMs: 200,
      getHeaders: async () => {
        headerCalls += 1;
        return headerCalls === 2 ? new Promise(() => undefined) : {};
      },
    });
    const error: unknown = await provider
      .request(prepareExecute({ commandId: "cmd-gt" }))
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: -32000,
      data: { commandId: "cmd-gt", submitted: false, transport: "timeout" },
    });
    expect(toCantonPrivyError(error)).toMatchObject({
      code: "TRANSPORT_FAILED",
      category: "timeout",
      outcome: "not-submitted",
      retryable: true,
    });
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("answers 4900, not submitted, when execute's headers reject after a disconnect", async () => {
    const ops: string[] = [];
    let headerCalls = 0;
    let disconnect: () => unknown = () => undefined;
    const { provider, ledger } = await setup({
      hook: (op, _body, forward) => {
        ops.push(op);
        return forward();
      },
      getHeaders: async () => {
        headerCalls += 1;
        if (headerCalls === 2) {
          disconnect();
          throw new Error("token refresh aborted");
        }
        return {};
      },
    });
    disconnect = () => provider.request({ method: "disconnect" });
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-ga" })),
    ).rejects.toMatchObject({
      code: 4900,
      data: { commandId: "cmd-ga", submitted: false },
    });
    expect(ops).toEqual(["prepare"]);
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("reports any failure after submission as -32002, except a ledger rejection", async () => {
    const executeFailures: Record<
      string,
      (forward: () => Promise<Response>) => Promise<Response>
    > = {
      network: () => Promise.reject(new TypeError("Failed to fetch")),
      "server error": async () => new Response("oops", { status: 502 }),
      "invalid params": async () =>
        new Response(
          JSON.stringify({ error: { code: -32602, message: "bad" } }),
          { status: 400 },
        ),
      replay: async (forward) => {
        await forward();
        return forward();
      },
    };
    for (const [name, failure] of Object.entries(executeFailures)) {
      const { provider } = await setup({
        hook: (op, _body, forward) =>
          op === "execute" ? failure(forward) : forward(),
      });
      await expect(
        provider.request(prepareExecute({ commandId: `cmd-${name.length}` })),
        name,
      ).rejects.toMatchObject({
        code: -32002,
        data: { commandId: `cmd-${name.length}` },
      });
    }

    const ledger = createLedger({
      executeSubmissionAndWait: async () => {
        throw { code: -32003, message: "CONTRACT_NOT_FOUND" };
      },
    });
    const rejected = await setup({ ledger });
    const events: unknown[] = [];
    rejected.provider.on("txChanged", (event) => events.push(event));
    await expect(
      rejected.provider.request(prepareExecute({ commandId: "cmd-r" })),
    ).rejects.toMatchObject({
      code: -32003,
      message: "CONTRACT_NOT_FOUND",
      data: { commandId: "cmd-r" },
    });
    expect(events.at(-1)).toEqual({
      status: "failed",
      commandId: "cmd-r",
      error: {
        code: -32003,
        message: "CONTRACT_NOT_FOUND",
        data: { commandId: "cmd-r", category: "ledger-rejected" },
      },
    });
  });

  it("keeps the ledger's category, Canton error ID and status on the provider error", async () => {
    const failWith = (error: unknown) =>
      createLedger({
        executeSubmissionAndWait: async () => {
          throw error;
        },
      });
    const duplicate = await setup({
      ledger: failWith(
        Object.assign(new Error("duplicate"), {
          name: "ApiError",
          status: 409,
          context: { code: "DUPLICATE_COMMAND", grpcCodeValue: 6 },
        }),
      ),
    });
    const duplicateError: unknown = await duplicate.provider
      .request(prepareExecute({ commandId: "cmd-dup" }))
      .catch((error: unknown) => error);
    expect(duplicateError).toMatchObject({
      code: -32002,
      message: expect.stringContaining("already has this operation"),
      data: {
        commandId: "cmd-dup",
        category: "duplicate",
        cantonErrorId: "DUPLICATE_COMMAND",
        status: 409,
      },
    });
    const rejected = await setup({
      ledger: failWith(
        Object.assign(new Error("missing"), {
          name: "ApiError",
          status: 404,
          context: { code: "CONTRACT_NOT_FOUND", grpcCodeValue: 5 },
        }),
      ),
    });
    const rejectedError: unknown = await rejected.provider
      .request(prepareExecute({ commandId: "cmd-rej" }))
      .catch((error: unknown) => error);
    expect(rejectedError).toMatchObject({
      code: -32003,
      data: {
        commandId: "cmd-rej",
        category: "ledger-rejected",
        cantonErrorId: "CONTRACT_NOT_FOUND",
        status: 404,
      },
    });
  });

  it("forwards only valid ledger facts from the backend's error data", async () => {
    const { provider } = await setup({
      hook: async (op, _body, forward) => {
        if (op !== "execute") return forward();
        return new Response(
          JSON.stringify({
            error: {
              code: -32002,
              message: "x",
              data: {
                category: "made-up",
                cantonErrorId: "not an id",
                status: "409",
                secret: "leak",
              },
            },
          }),
          { status: 500 },
        );
      },
    });
    const error: unknown = await provider
      .request(prepareExecute({ commandId: "cmd-bad" }))
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: -32002,
      data: { commandId: "cmd-bad" },
    });
    expect(Object.keys((error as { data: object }).data).sort()).toEqual([
      "commandId",
    ]);
  });

  it("aborts a pending approval on disconnect and answers 4900 afterwards", async () => {
    let confirmSignal: AbortSignal | undefined;
    const { provider, ledger } = await setup({
      confirm: (_request, { signal }) => {
        confirmSignal = signal;
        return new Promise<boolean>(() => undefined);
      },
    });
    const accounts: unknown[] = [];
    provider.on("accountsChanged", (value) => accounts.push(value));
    const pending = provider.request(prepareExecute());
    await vi.waitFor(() => expect(confirmSignal).toBeDefined());
    await expect(provider.request({ method: "disconnect" })).resolves.toBe(
      null,
    );
    await expect(pending).rejects.toMatchObject({ code: 4900 });
    expect(confirmSignal?.aborted).toBe(true);
    expect(accounts).toEqual([[]]);
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    for (const method of ["getPrimaryAccount", "listAccounts"]) {
      await expect(provider.request({ method })).rejects.toMatchObject({
        code: 4900,
      });
    }
    await expect(
      provider.request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
      }),
    ).rejects.toMatchObject({ code: 4900 });
    await expect(provider.request({ method: "isConnected" })).resolves.toEqual({
      isConnected: false,
      isNetworkConnected: false,
    });
    await expect(provider.request({ method: "connect" })).resolves.toEqual({
      isConnected: true,
      isNetworkConnected: true,
    });
    await expect(
      provider.request({ method: "getPrimaryAccount" }),
    ).resolves.toMatchObject({ status: "allocated" });
  });

  it("signs the ownership message's UTF-8 bytes and refuses binary-looking messages", async () => {
    const { key, provider, privy } = await setup();
    const message = ownershipMessage(key.partyId);
    const result = (await provider.request({
      method: "signMessage",
      params: { message },
    })) as { signature: string };
    expect(base64ToBytes(result.signature)).toHaveLength(64);
    await expect(
      key.verify(new TextEncoder().encode(message), result.signature),
    ).resolves.toBe(true);
    // The message's UTF-8 bytes go to Privy's raw signing unchanged.
    expect(privy.calls[0]?.message).toEqual(new TextEncoder().encode(message));

    for (const refused of [
      "",
      "a".repeat(32),
      `\u0012 ${"a".repeat(32)}`,
      `${"a".repeat(70)}\u0000`,
      // A lone surrogate is signed as U+FFFD (EF BF BD), not as the code point shown.
      `${"x".repeat(70)}\uD800`,
      `\uDC00\uD800${"x".repeat(70)}`,
    ]) {
      await expect(
        provider.request({
          method: "signMessage",
          params: { message: refused },
        }),
      ).rejects.toMatchObject({ code: -32602 });
    }
    await expect(
      provider.request({ method: "signMessage", params: { msg: message } }),
    ).rejects.toMatchObject({ code: -32602 });
  });

  it("asks the app, then Privy signs the message, and a decline signs nothing", async () => {
    const confirm = vi.fn(async () => true);
    const { key, provider, privy } = await setup({
      confirm,
    });
    const events: unknown[] = [];
    provider.on("messageSignature", (event) =>
      events.push((event as { status: string }).status),
    );
    const message = ownershipMessage(key.partyId);
    await expect(
      provider.request({ method: "signMessage", params: { message } }),
    ).resolves.toMatchObject({ signature: expect.any(String) as unknown });
    expect(confirm).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "message",
        partyId: key.partyId,
        message,
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) as unknown }),
    );
    expect(events).toEqual(["pending", "signed"]);

    confirm.mockResolvedValueOnce(false);
    await expect(
      provider.request({ method: "signMessage", params: { message } }),
    ).rejects.toMatchObject({ code: 4001 });
    expect(privy.signRawHash).toHaveBeenCalledTimes(1);
    expect(events.slice(2)).toEqual(["pending", "failed"]);
  });

  it("Privy MFA cancel: answers 4001 when the user cancels a message in Privy", async () => {
    const { key, provider, privy } = await setup();
    const events: unknown[] = [];
    provider.on("messageSignature", (event) =>
      events.push((event as { status: string }).status),
    );
    privy.signRawHash.mockRejectedValueOnce(mfaEnrollmentCanceled());
    await expect(
      provider.request({
        method: "signMessage",
        params: { message: ownershipMessage(key.partyId) },
      }),
    ).rejects.toMatchObject({ code: 4001 });
    expect(events).toEqual(["pending", "failed"]);
  });

  it("relays ledgerApi reads and maps their failures", async () => {
    let status: number | null = null;
    const { provider, ledger } = await setup({
      hook: async (op, _body, forward) =>
        op === "ledgerApi" && status !== null
          ? new Response("", { status })
          : forward(),
    });
    await expect(
      provider.request({
        method: "ledgerApi",
        params: { requestMethod: "GET", resource: "/v2/state/ledger-end" },
      }),
    ).resolves.toEqual({ offset: 5 });

    status = 429;
    await expect(
      provider.request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
      }),
    ).rejects.toMatchObject({ code: -32005 });
    status = null;

    ledger.mocks.read.mockRejectedValueOnce({
      code: -32001,
      message: "not found",
    });
    await expect(
      provider.request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
      }),
    ).rejects.toMatchObject({ code: -32001, message: "not found" });

    // An empty query is no query (DA's ACSReader always sends one); an unknown key is a parameter error.
    await expect(
      provider.request({
        method: "ledgerApi",
        params: {
          requestMethod: "get",
          resource: "/v2/state/ledger-end",
          query: {},
        },
      }),
    ).resolves.toEqual({ offset: 5 });
    await expect(
      provider.request({
        method: "ledgerApi",
        params: {
          requestMethod: "get",
          resource: "/v2/state/ledger-end",
          query: { a: 1 },
        },
      }),
    ).rejects.toMatchObject({ code: -32602 });
    await expect(
      provider.request({
        method: "ledgerApi",
        params: {
          requestMethod: "get",
          resource: "/v2/state/ledger-end",
          query: { limit: -1 },
        },
      }),
    ).rejects.toMatchObject({ code: -32602 });
    // `path` is refused clearly: the values go in the resource.
    await expect(
      provider.request({
        method: "ledgerApi",
        params: {
          requestMethod: "get",
          resource: "/v2/parties/{party}",
          path: { party: "alice" },
        },
      }),
    ).rejects.toMatchObject({
      code: 4200,
      message: expect.stringMatching(/path/u) as unknown,
    });
  });

  it("answers 4200 for unknown methods and -32600 for malformed requests", async () => {
    const { provider } = await setup();
    await expect(
      provider.request({ method: "eth_sendTransaction" }),
    ).rejects.toMatchObject({ code: 4200 });
    await expect(
      provider.request({
        method: "status",
        extra: true,
      } as unknown as { method: string }),
    ).rejects.toMatchObject({ code: -32600 });
    await expect(
      provider.request({ method: 1 } as unknown as { method: string }),
    ).rejects.toBeInstanceOf(CantonProviderError);
  });
});

async function account(hint = "alice") {
  const key = await createKey(hint);
  return {
    key,
    account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
  };
}

function envelope(op: string, claimed: Cip103Account, params: unknown) {
  return {
    protocol: "canton-privy-rpc",
    version: 1,
    op,
    account: claimed,
    params,
  };
}

async function signedSubmission(
  key: Key,
  op: {
    readonly operationId: string;
    readonly requestId: string;
    readonly bindingToken: string;
    readonly payloadHex: string;
  },
  payloadHex = op.payloadHex,
) {
  return {
    operationId: op.operationId,
    requestId: op.requestId,
    bindingToken: op.bindingToken,
    publicKeyDer: key.publicKeyDer,
    signatureBase64: bytesToBase64(
      await key.sign(Uint8Array.from(Buffer.from(payloadHex, "hex"))),
    ),
  };
}

const ACS_PAGE = "/v2/state/active-contracts-page";

function acsBody(partyId: string, extra: Record<string, unknown> = {}) {
  return {
    activeAtOffset: 5,
    eventFormat: {
      verbose: false,
      filtersByParty: {
        [partyId]: {
          cumulative: [
            {
              identifierFilter: {
                InterfaceFilter: {
                  value: {
                    interfaceId:
                      "#splice-api-token-holding-v1:Splice.Api.Token.HoldingV1:Holding",
                    includeInterfaceView: true,
                    includeCreatedEventBlob: false,
                  },
                },
              },
            },
          ],
        },
      },
    },
    maxPageSize: 200,
    ...extra,
  };
}

describe("CIP-0103 backend", () => {
  it("prepares 1 to 32 commands as one submission, asking the command policy once with the list", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const check = vi.fn(async () => ({ allow: true as const }));
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: { check },
      },
    });
    const prepare = (commands: unknown, commandId = "cmd-many") =>
      backend.handle(
        envelope("prepare", alice, { commandId, commands }),
        SESSION,
      );
    const most = Array.from(
      { length: MAX_COMMANDS_PER_SUBMISSION },
      (_, index) => mintOfferCommand(`00e${String(index)}`),
    );
    await expect(prepare(most)).resolves.toMatchObject({ status: 200 });
    expect(check).toHaveBeenCalledTimes(1);
    expect(check).toHaveBeenCalledWith(
      expect.objectContaining({ operation: "prepare", commands: most }),
    );
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ commandId: "cmd-many", commands: most }),
    );
    check.mockClear();
    for (const commands of [
      [],
      [
        ...most,
        mintOfferCommand(
          "00f000000000000000000000000000000000000000000000000000000000000000",
        ),
      ],
      [mintOfferCommand(), {}],
      mintOfferCommand(),
    ]) {
      await expect(prepare(commands, "cmd-bad")).resolves.toMatchObject({
        body: { error: { code: -32602, data: { submitted: false } } },
      });
    }
    // The old single-command field is not a fallback.
    await expect(
      backend.handle(
        envelope("prepare", alice, {
          commandId: "cmd-old",
          command: mintOfferCommand(),
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({ body: { error: { code: -32602 } } });
    expect(check).not.toHaveBeenCalled();
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
  });

  it("prepares an organization operation of several commands, asking the command policy about all of them; 33 are refused before anyone", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const check = vi.fn(async () => ({ allow: true as const }));
    const actor = vi.fn(() => true);
    const keyQuorum = vi.fn(() => ({
      keyQuorumId: "kq-org",
      threshold: 1,
      userIds: ["did:privy:alice", "did:privy:bob"],
      authorizationPublicKeysDer: [],
    }));
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      ledger,
      synchronizerId: SYNCHRONIZER,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      organization: { keyQuorum },
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: { check },
        organization: { actor },
      },
    });
    await expect(
      backend.handle(
        envelope("prepare", alice, {
          commandId: "cmd-org-33",
          commands: Array.from(
            { length: MAX_COMMANDS_PER_SUBMISSION + 1 },
            () =>
              mintOfferCommand(
                "00a000000000000000000000000000000000000000000000000000000000000000",
              ),
          ),
          organization: { ttlMs: 60_000 },
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({
      body: { error: { code: -32602, data: { submitted: false } } },
    });
    expect(actor).not.toHaveBeenCalled();
    expect(keyQuorum).not.toHaveBeenCalled();
    expect(check).not.toHaveBeenCalled();
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();

    const commands = [
      mintOfferCommand(
        "00a000000000000000000000000000000000000000000000000000000000000000",
      ),
      mintOfferCommand(
        "00b000000000000000000000000000000000000000000000000000000000000000",
      ),
    ];
    const prepared = await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd-org-two",
        commands,
        organization: { ttlMs: 60_000 },
      }),
      SESSION,
    );
    expect(prepared).toMatchObject({ status: 200 });
    expect(check).toHaveBeenCalledTimes(1);
    expect(check).toHaveBeenCalledWith(
      expect.objectContaining({ operation: "prepare", commands }),
    );
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ commands }),
    );
  });

  it("refuses callers that do not own the claimed account", async () => {
    const { account: alice } = await account();
    const { account: bob } = await account("bob");
    const nobody = await createBackend({ resolveAccount: async () => null });
    const read = envelope("ledgerApi", alice, {
      requestMethod: "get",
      resource: "/v2/state/ledger-end",
    });
    await expect(nobody.backend.handle(read, SESSION)).resolves.toMatchObject({
      status: 401,
      body: { error: { code: 4100 } },
    });

    const swapped = await createBackend({ resolveAccount: async () => bob });
    await expect(swapped.backend.handle(read, SESSION)).resolves.toMatchObject({
      body: { error: { code: 4100 } },
    });

    const { backend } = await createBackend();
    await expect(
      backend.handle(
        envelope(
          "ledgerApi",
          {
            partyId: `alice::${bob.partyId.split("::")[1]}`,
            publicKeyDer: alice.publicKeyDer,
          },
          { requestMethod: "get", resource: "/v2/state/ledger-end" },
        ),
        SESSION,
      ),
    ).resolves.toMatchObject({ body: { error: { code: 4100 } } });
    await expect(
      backend.handle({ ...read, extra: 1 }, SESSION),
    ).resolves.toMatchObject({
      status: 400,
      body: { error: { code: -32600 } },
    });
    await expect(
      backend.handle({ ...read, op: "removeParty" }, SESSION),
    ).resolves.toMatchObject({
      status: 404,
      body: { error: { code: -32601 } },
    });
  });

  it("prepares under V2, with no maxRecordTime, when the backend names V2", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({
      ledger,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    const response = await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd-1",
        commands: [mintOfferCommand()],
      }),
      SESSION,
    );
    expect(response).toMatchObject({
      status: 200,
      body: {
        result: {
          context: {
            commandId: "cmd-1",
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
          },
        },
      },
    });
    // V2's hash does not cover a maxRecordTime, so none is sent.
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith({
      partyId: alice.partyId,
      commandId: "cmd-1",
      commands: [mintOfferCommand()],
      disclosedContracts: [],
      synchronizerId: SYNCHRONIZER,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
  });

  it("prepares as the caller's party under the command policy", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const response = await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd-1",
        commands: [mintOfferCommand()],
      }),
      SESSION,
    );
    expect(response).toMatchObject({
      status: 200,
      body: {
        result: {
          purpose: "interactive-submission",
          requestId: "cmd-1",
          partyId: alice.partyId,
          synchronizerId: SYNCHRONIZER,
          context: {
            commandId: "cmd-1",
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
          },
        },
      },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ partyId: alice.partyId }),
    );

    const denied = await createBackend({ authorizeCommand: () => false });
    await expect(
      denied.backend.handle(
        envelope("prepare", alice, {
          commandId: "cmd-2",
          commands: [mintOfferCommand()],
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({
      status: 400,
      body: { error: { code: -32000, message: "Command not allowed." } },
    });

    await expect(
      backend.handle(
        envelope("prepare", alice, {
          commandId: "cmd-3",
          commands: [{ ...mintOfferCommand(), CreateCommand: {} }],
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({ body: { error: { code: -32602 } } });
  });

  it("resolves the synchronizer from the request, the disclosed contracts, then the default", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const prepare = (params: Record<string, unknown>) =>
      backend.handle(
        envelope("prepare", alice, {
          commandId: "cmd",
          commands: [mintOfferCommand()],
          ...params,
        }),
        SESSION,
      );
    const disclosed = (synchronizerId: string) => ({
      contractId:
        "00c000000000000000000000000000000000000000000000000000000000000000",
      templateId: MINT_OFFER,
      createdEventBlob: "YmxvYg==",
      synchronizerId,
    });
    await prepare({
      synchronizerId: "explicit::1220",
      disclosedContracts: [disclosed("disclosed::1220")],
    });
    await prepare({ disclosedContracts: [disclosed("disclosed::1220")] });
    await prepare({});
    expect(
      ledger.mocks.prepareSubmission.mock.calls.map(
        ([input]) => input.synchronizerId,
      ),
    ).toEqual(["explicit::1220", "disclosed::1220", SYNCHRONIZER]);
    await expect(
      prepare({
        disclosedContracts: [disclosed("one::1220"), disclosed("two::1220")],
      }),
    ).resolves.toMatchObject({ body: { error: { code: -32602 } } });
  });

  it("allows only listed package-name commands", () => {
    const rules = ruleCheck(Object.values(TOKEN_WALLET_ACTIONS));
    const account = {
      partyId: `alice::1220${"a".repeat(64)}`,
      publicKeyDer: "unused",
    };
    const allow = (input: {
      readonly command: Cip103Command;
      readonly packageIdSelectionPreference?: readonly string[];
    }) => rules({ ...input, account });
    expect(allow({ command: mintOfferCommand() })).toBe(true);
    // A rule with an argument check refuses without the account it checks against.
    expect(rules({ command: mintOfferCommand() })).toBe(false);
    expect(
      allow({ command: mintOfferCommand(), packageIdSelectionPreference: [] }),
    ).toBe(true);
    // A preference can pin which vetted version the reference runs, which a rule cannot judge.
    expect(
      allow({
        command: mintOfferCommand(),
        packageIdSelectionPreference: ["older-vetted-package"],
      }),
    ).toBe(false);
    expect(
      allow({
        command: {
          ExerciseCommand: {
            templateId: TRANSFER_FACTORY,
            contractId:
              "00f000000000000000000000000000000000000000000000000000000000000000",
            choice: "TransferFactory_Transfer",
            choiceArgument: {},
          },
        },
      }),
    ).toBe(false);
    expect(
      allow({
        command: {
          ExerciseCommand: {
            templateId: `abc123${MINT_OFFER.slice(MINT_OFFER.indexOf(":"))}`,
            contractId:
              "00d100000000000000000000000000000000000000000000000000000000000000",
            choice: "MintOffer_Accept",
            choiceArgument: {},
          },
        },
      }),
    ).toBe(false);
    expect(
      allow({
        command: {
          ExerciseCommand: {
            templateId: MINT_OFFER,
            contractId:
              "00d100000000000000000000000000000000000000000000000000000000000000",
            choice: "MintOffer_Reject",
            choiceArgument: {},
          },
        },
      }),
    ).toBe(false);
    expect(
      allow({
        command: {
          CreateAndExerciseCommand: {
            templateId: MINT_OFFER,
            createArguments: {},
            choice: "MintOffer_Accept",
            choiceArgument: {},
          },
        },
      }),
    ).toBe(false);
    expect(() =>
      allowChoices([
        {
          templateId: "pkg:Module:Entity" as `#${string}:${string}:${string}`,
          choice: "C",
        },
      ]),
    ).toThrow();
  });

  it("executes a signed operation once, for its own audience only", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const prepared = (await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd",
        commands: [mintOfferCommand()],
      }),
      SESSION,
    )) as {
      body: {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      };
    };
    const op = prepared.body.result;
    const signatureBase64 = bytesToBase64(
      await key.sign(Uint8Array.from(Buffer.from(op.payloadHex, "hex"))),
    );
    const submission = {
      operationId: op.operationId,
      requestId: op.requestId,
      bindingToken: op.bindingToken,
      publicKeyDer: alice.publicKeyDer,
      signatureBase64,
    };
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toEqual({
      status: 200,
      body: {
        result: {
          commandId: "cmd",
          updateId: "update-1",
          completionOffset: 42,
        },
      },
    });
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledWith(
      expect.objectContaining({
        submissionId: op.operationId,
        signatureBase64,
      }),
    );
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toMatchObject({ body: { error: { code: -32002 } } });

    const elsewhere = await createCantonPrivyOperationIssuer({
      audience: "another-app",
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    const foreign = await elsewhere.issue({
      requestId: "cmd",
      purpose: "interactive-submission",
      partyId: alice.partyId,
      publicKeyDer: alice.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex: "cd".repeat(32),
    });
    await expect(
      backend.handle(
        envelope("execute", alice, {
          operationId: foreign.operationId,
          requestId: foreign.requestId,
          bindingToken: foreign.bindingToken,
          publicKeyDer: alice.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(
              Uint8Array.from(Buffer.from("cd".repeat(32), "hex")),
            ),
          ),
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({ status: 401, body: { error: { code: 4100 } } });
  });

  it("answers -32003 when the ledger rejects the transaction", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger({
      executeSubmissionAndWait: async () => {
        throw { code: -32003, message: "INSUFFICIENT_FUNDS" };
      },
    });
    const { backend } = await createBackend({ ledger });
    const prepared = (await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd",
        commands: [mintOfferCommand()],
      }),
      SESSION,
    )) as {
      body: {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      };
    };
    const op = prepared.body.result;
    await expect(
      backend.handle(
        envelope("execute", alice, {
          operationId: op.operationId,
          requestId: op.requestId,
          bindingToken: op.bindingToken,
          publicKeyDer: alice.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(Uint8Array.from(Buffer.from(op.payloadHex, "hex"))),
          ),
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({
      status: 500,
      body: {
        error: {
          code: -32003,
          message: "INSUFFICIENT_FUNDS",
          data: { commandId: "cmd" },
        },
      },
    });
  });

  async function prepareOp(backend: Backend, claimed: Cip103Account) {
    const response = (await backend.handle(
      envelope("prepare", claimed, {
        commandId: "cmd",
        commands: [mintOfferCommand()],
      }),
      SESSION,
    )) as {
      body: {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      };
    };
    return response.body.result;
  }

  it("reports a replay claim the store could not answer as -32002, not as not submitted", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({
      ledger,
      replayStore: {
        claim: () => Promise.reject(new Error("connection reset")),
      },
    });
    const op = await prepareOp(backend, alice);
    const response = (await backend.handle(
      envelope("execute", alice, await signedSubmission(key, op)),
      SESSION,
    )) as { body: { error: { code: number; data?: unknown } } };
    expect(response.body.error.code).toBe(-32002);
    expect(response.body.error.data).toBeUndefined();
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses another account's operation without using it up", async () => {
    const { key, account: alice } = await account();
    const { account: bob } = await account("bob");
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const op = await prepareOp(backend, alice);
    const submission = await signedSubmission(key, op);
    await expect(
      backend.handle(envelope("execute", bob, submission), SESSION),
    ).resolves.toMatchObject({
      status: 401,
      body: { error: { code: 4100, data: { submitted: false } } },
    });
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toMatchObject({ status: 200 });
  });

  it("asks the command policy again at execute with the commands prepare kept; a rule that now denies refuses before the ledger and closes the operation", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    let open = true;
    const check = vi.fn(async (input: CantonPrivyCommandCheckInput<string>) =>
      open
        ? { allow: true as const }
        : {
            allow: false as const,
            code: "POLICY_DENIED" as const,
            reason: `closed at ${input.operation}`,
          },
    );
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: sharedReplayStore(),
      ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: { check },
      },
    });
    const commands = [mintOfferCommand()];
    const prepared = (await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd",
        commands,
        synchronizerId: SYNCHRONIZER,
        packageIdSelectionPreference: ["pkg-1"],
      }),
      SESSION,
    )) as { body: { result: Parameters<typeof signedSubmission>[1] } };
    const op = prepared.body.result;
    const submission = await signedSubmission(key, op);

    // Signed while allowed, refused once the rule denies: nothing reaches the ledger.
    open = false;
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toMatchObject({
      body: {
        error: {
          code: -32000,
          data: {
            submitted: false,
            category: "not-allowed",
            backendCode: "POLICY_DENIED",
            reason: "closed at execute",
          },
        },
      },
    });
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect(check.mock.calls.map(([input]) => input.operation)).toEqual([
      "prepare",
      "execute",
    ]);
    expect(check.mock.calls[1]?.[0]).toMatchObject({
      commands,
      disclosedContracts: [],
      synchronizerId: SYNCHRONIZER,
      packageIdSelectionPreference: ["pkg-1"],
      account: { partyId: alice.partyId, organization: false },
    });

    // The refusal closed it: allowed again, the same submission is not executed; the dApp prepares again.
    open = true;
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toMatchObject({ body: { error: { code: -32002 } } });
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("ignores a disclosed-contract replacement the policy returns at execute, and executes", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: sharedReplayStore(),
      ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: {
          check: async (input: CantonPrivyCommandCheckInput<string>) =>
            input.operation === "prepare"
              ? { allow: true as const }
              : ({
                  allow: true as const,
                  replaceDisclosedContracts: [7],
                } as never),
        },
      },
    });
    const prepared = (await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd",
        commands: [mintOfferCommand()],
        synchronizerId: SYNCHRONIZER,
      }),
      SESSION,
    )) as { body: { result: Parameters<typeof signedSubmission>[1] } };
    const submission = await signedSubmission(key, prepared.body.result);
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toMatchObject({
      status: 200,
      body: { result: { updateId: "update-1" } },
    });
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("keeps the policy's code and reason when the provider is refused at execute", async () => {
    const key = await createKey();
    const ledger = createLedger();
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: sharedReplayStore(),
      ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: {
          check: async (input) =>
            input.operation === "execute"
              ? {
                  allow: false as const,
                  code: "POLICY_DENIED" as const,
                  reason: "Trading is paused.",
                }
              : { allow: true as const },
        },
      },
    });
    const provider = await createCantonPrivyProvider({
      audience: AUDIENCE,
      wallet: userWallet(privyWallet(key)),
      partyId: key.partyId,
      networkId: "canton:devnet",
      transport: createCantonPrivyFetchTransport({
        url: "/api/canton",
        fetch: backendFetch(backend),
      }),
    });
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-paused" })),
    ).rejects.toMatchObject({
      code: -32000,
      reason: "Trading is paused.",
      data: {
        commandId: "cmd-paused",
        submitted: false,
        category: "not-allowed",
        backendCode: "POLICY_DENIED",
      },
    });
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("prepares, checks and keeps the package preference as it was when checked, whatever the caller changes meanwhile", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    const preference = ["pkg-safe"];
    const check = vi.fn(async (input: CantonPrivyCommandCheckInput<string>) => {
      if (input.operation === "prepare") preference[0] = "pkg-unsafe";
      return JSON.stringify(input.packageIdSelectionPreference) ===
        '["pkg-safe"]'
        ? { allow: true as const }
        : { allow: false as const };
    });
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: { check },
      },
    });
    const prepared = (await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd",
        commands: [mintOfferCommand()],
        packageIdSelectionPreference: preference,
      }),
      SESSION,
    )) as { body: { result: Parameters<typeof signedSubmission>[1] } };
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ packageIdSelectionPreference: ["pkg-safe"] }),
    );
    await expect(
      backend.handle(
        envelope(
          "execute",
          alice,
          await signedSubmission(key, prepared.body.result),
        ),
        SESSION,
      ),
    ).resolves.toMatchObject({ status: 200 });
    expect(check.mock.calls[1]?.[0].packageIdSelectionPreference).toEqual([
      "pkg-safe",
    ]);
  });

  it.each([
    ["the default replay store", undefined],
    [
      "an in-memory replay store passed in",
      createInMemoryCantonPrivyReplayStore,
    ],
    [
      "a store that does not say it is shared",
      (): CantonPrivyReplayStore => {
        const inner = createInMemoryCantonPrivyReplayStore();
        return { claim: (input) => inner.claim(input) };
      },
    ],
  ] as const)(
    "answers a refusal at execute as outcome unknown, with the policy's reason, with %s",
    async (_name, store) => {
      const key = await createKey();
      const ledger = createLedger();
      // A process-local store holds this instance's claims only, so another instance (or process) may have executed it.
      const backend = await backendFor<string>({
        networkId: NETWORK_ID,
        audience: AUDIENCE,
        secret: SECRET,
        ...(store ? { replayStore: store() } : {}),
        ledger,
        synchronizerId: SYNCHRONIZER,
        policy: {
          writes: () => true,
          account: async (auth, claimed) => (auth === SESSION ? claimed : null),
          commands: {
            check: async (input) =>
              input.operation === "execute"
                ? {
                    allow: false as const,
                    code: "POLICY_DENIED" as const,
                    reason: "Trading is paused.",
                  }
                : { allow: true as const },
          },
        },
      });
      const provider = await createCantonPrivyProvider({
        audience: AUDIENCE,
        wallet: userWallet(privyWallet(key)),
        partyId: key.partyId,
        networkId: "canton:devnet",
        transport: createCantonPrivyFetchTransport({
          url: "/api/canton",
          fetch: backendFetch(backend),
        }),
      });
      const failure = await provider
        .request(prepareExecute({ commandId: "cmd-paused" }))
        .catch((error: unknown) => error as CantonProviderError);
      expect(failure).toMatchObject({
        code: -32002,
        reason: "Trading is paused.",
        data: {
          commandId: "cmd-paused",
          category: "not-allowed",
          backendCode: "POLICY_DENIED",
        },
      });
      expect(
        (failure as CantonProviderError).data?.["submitted"],
      ).toBeUndefined();
      expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    },
  );

  it("with the default replay store, answers a policy that throws at execute as outcome unknown, its cause kept for onError", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    const failure = new Error("flag store unreachable");
    const onError = vi.fn();
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      ledger,
      synchronizerId: SYNCHRONIZER,
      onError,
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: {
          check: async (input) => {
            if (input.operation === "execute") throw failure;
            return { allow: true as const };
          },
        },
      },
    });
    const op = await prepareOp(backend, alice);
    const answer = (await backend.handle(
      envelope("execute", alice, await signedSubmission(key, op)),
      SESSION,
    )) as { body: { error: { code: number; message: string } } };
    expect(answer.body.error.code).toBe(-32002);
    expect(answer.body.error.message).not.toMatch(/prepare it again/u);
    expect(onError).toHaveBeenCalledWith(
      expect.objectContaining({ code: -32002, cause: failure }),
    );
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("answers a retry of an executed operation as outcome unknown, not submitted: false, when the policy now denies it", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    let open = true;
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: sharedReplayStore(),
      ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: {
          check: async () =>
            open
              ? { allow: true as const }
              : { allow: false as const, code: "POLICY_DENIED" as const },
        },
      },
    });
    const op = await prepareOp(backend, alice);
    const submission = await signedSubmission(key, op);
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toMatchObject({ status: 200 });

    // Its answer lost, the dApp retries once the rule denies: it must not read the refusal as "never submitted".
    open = false;
    const retry = (await backend.handle(
      envelope("execute", alice, submission),
      SESSION,
    )) as { body: { error: { code: number; data?: Record<string, unknown> } } };
    expect(retry.body.error.code).toBe(-32002);
    expect(retry.body.error.data?.["submitted"]).not.toBe(false);
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses at execute a token that carries no commands to check again (issued before execute asked), before the ledger", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({
      ledger,
      replayStore: sharedReplayStore(),
    });
    const op = await prepareOp(backend, alice);
    const body = JSON.parse(
      Buffer.from(op.bindingToken.split(".")[1]!, "base64url").toString("utf8"),
    ) as {
      operation: { context: Record<string, string> };
      state: Record<string, unknown>;
    };
    const {
      commands: _commands,
      disclosedContracts: _disclosed,
      ...legacyState
    } = body.state;
    const issuer = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    const legacy = await issuer.issue({
      requestId: op.requestId,
      purpose: "interactive-submission",
      partyId: alice.partyId,
      publicKeyDer: alice.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex: op.payloadHex,
      context: body.operation.context,
      state: legacyState as never,
    });
    await expect(
      backend.handle(
        envelope("execute", alice, await signedSubmission(key, legacy)),
        SESSION,
      ),
    ).resolves.toMatchObject({
      status: 401,
      body: { error: { code: 4100, data: { submitted: false } } },
    });
    // With a process-local store it may have run elsewhere: outcome unknown, never "prepare it again".
    const { backend: local } = await createBackend({ ledger });
    const answer = (await local.handle(
      envelope("execute", alice, await signedSubmission(key, legacy)),
      SESSION,
    )) as { body: { error: { code: number; message: string } } };
    expect(answer.body.error.code).toBe(-32002);
    expect(answer.body.error.message).not.toMatch(/prepare it again/u);
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses a submission whose binding token could not hold its commands and disclosed contracts, nothing submitted", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const check = vi.fn(async () => ({ allow: true as const }));
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      ledger,
      synchronizerId: SYNCHRONIZER,
      policy: {
        writes: () => true,
        account: async (auth, claimed) => (auth === SESSION ? claimed : null),
        commands: { check },
      },
    });
    const commands = [mintOfferCommand()];
    const disclosed = (blobs: readonly number[]) =>
      blobs.map((length, index) => ({
        contractId: `00d${String(index)}`,
        createdEventBlob: "A".repeat(length),
      }));
    const prepare = (disclosedContracts: unknown, commandId: string) =>
      backend.handle(
        envelope("prepare", alice, { commandId, commands, disclosedContracts }),
        SESSION,
      );
    const tooLarge = {
      body: {
        error: {
          code: -32602,
          message: expect.stringContaining(
            "must fit one binding token",
          ) as unknown,
          data: { submitted: false },
        },
      },
    };

    // The kept lists alone cannot fit: refused before the policy and the participant.
    await expect(
      prepare(disclosed([450_000, 450_000]), "cmd-big"),
    ).resolves.toMatchObject(tooLarge);
    expect(check).not.toHaveBeenCalled();
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();

    // They fit alone, but not beside the prepared transaction: refused when the token is issued.
    const base = JSON.stringify({
      commands,
      disclosedContracts: disclosed([0]),
    }).length;
    const fits = Math.floor((MAX_BINDING_TOKEN_LENGTH * 3) / 4) - base - 8;
    await expect(prepare(disclosed([fits]), "cmd-edge")).resolves.toMatchObject(
      tooLarge,
    );
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
  });

  it("refuses tampered, mis-signed and expired submissions without using them up", async () => {
    const { key, account: alice } = await account();
    const other = await createKey("alice");
    let clock = Date.parse("2026-11-16T12:00:00.000Z");
    const ledger = createLedger({}, () => clock);
    const { backend } = await createBackend({ ledger, now: () => clock });
    const op = await prepareOp(backend, alice);
    const good = await signedSubmission(key, op);
    // One character of the MAC'd body changed (index 10 is inside it: "cpb1." is 5 characters).
    const flipped = good.bindingToken[10] === "A" ? "B" : "A";
    const cases: [string, Record<string, string>, number, number][] = [
      [
        "altered token",
        {
          ...good,
          bindingToken: `${good.bindingToken.slice(0, 10)}${flipped}${good.bindingToken.slice(11)}`,
        },
        401,
        4100,
      ],
      [
        "signature over another payload",
        await signedSubmission(key, op, "ab".repeat(32)),
        400,
        -32602,
      ],
      [
        "signature by another key",
        {
          ...good,
          signatureBase64: (await signedSubmission(other, op)).signatureBase64,
        },
        400,
        -32602,
      ],
    ];
    for (const [name, submission, status, code] of cases) {
      await expect(
        backend.handle(envelope("execute", alice, submission), SESSION),
        name,
      ).resolves.toMatchObject({
        status,
        body: { error: { code, data: { submitted: false } } },
      });
    }
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    await expect(
      backend.handle(envelope("execute", alice, good), SESSION),
    ).resolves.toMatchObject({ status: 200 });

    // Expired: the backend cannot tell a never-executed operation from a retry of an executed one (expiry is checked
    // before the replay store), so the outcome is unknown, never "not submitted".
    const expiring = await prepareOp(backend, alice);
    clock += 6 * 60_000;
    const expired = (await backend.handle(
      envelope("execute", alice, await signedSubmission(key, expiring)),
      SESSION,
    )) as { status: number; body: { error: Record<string, unknown> } };
    expect(expired).toMatchObject({
      status: 500,
      body: { error: { code: -32002 } },
    });
    expect(expired.body.error["data"]).toBeUndefined();
    // The executed operation, retried after its token expired: the same answer.
    await expect(
      backend.handle(envelope("execute", alice, good), SESSION),
    ).resolves.toMatchObject({ body: { error: { code: -32002 } } });
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("never executes bytes other than the ones prepared and signed", async () => {
    const { key, account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const opA = await prepareOp(backend, alice);
    const resultB = (await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd-b",
        commands: [
          mintOfferCommand(
            "00d200000000000000000000000000000000000000000000000000000000000000",
          ),
        ],
      }),
      SESSION,
    )) as {
      body: {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      };
    };
    const opB = resultB.body.result;
    const [preparedA, preparedB] = await Promise.all(
      ledger.mocks.prepareSubmission.mock.results.map(
        (result) =>
          result.value as ReturnType<CantonLedgerPort["prepareSubmission"]>,
      ),
    );
    if (!preparedA || !preparedB) throw new Error("expected two prepares");
    const txA = preparedA.preparedTransaction;
    const txB = preparedB.preparedTransaction;
    expect(txA).not.toBe(txB);
    expect(opA.payloadHex).toBe(preparedA.preparedTransactionHashHex);
    const goodA = await signedSubmission(key, opA);
    const goodB = await signedSubmission(key, opB);

    // A token that looks valid: the same operation, issued under another secret, carrying B's bytes.
    const attacker = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: "attacker-binding-secret-with-32-bytes!",
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    const forged = await attacker.issue({
      requestId: opA.requestId,
      purpose: "interactive-submission",
      partyId: alice.partyId,
      publicKeyDer: alice.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex: opA.payloadHex,
      context: {
        commandId: "cmd",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      },
      state: {
        preparedTransaction: txB,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        commandId: "cmd",
      },
    });
    // The operation ID does not depend on the secret.
    expect(forged.operationId).toBe(opA.operationId);

    const cases: [string, Record<string, unknown>, number, number][] = [
      [
        "B's bytes in A's token, A's MAC kept",
        {
          ...goodA,
          bindingToken: withPreparedTransaction(goodA.bindingToken, txB),
        },
        401,
        4100,
      ],
      [
        "A token from another secret, with A's genuine signature",
        { ...goodA, bindingToken: forged.bindingToken },
        401,
        4100,
      ],
      [
        "an extra preparedTransaction param",
        { ...goodA, preparedTransaction: txB },
        400,
        -32602,
      ],
      [
        "B's operation with A's signature",
        { ...goodB, signatureBase64: goodA.signatureBase64 },
        400,
        -32602,
      ],
      [
        "A's operation ID with B's token",
        { ...goodA, bindingToken: goodB.bindingToken },
        401,
        4100,
      ],
    ];
    for (const [name, submission, status, code] of cases) {
      await expect(
        backend.handle(envelope("execute", alice, submission), SESSION),
        name,
      ).resolves.toMatchObject({
        status,
        body: { error: { code, data: { submitted: false } } },
      });
    }
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();

    // Neither operation was used up, and each executes exactly the bytes its prepare returned.
    await expect(
      backend.handle(envelope("execute", alice, goodA), SESSION),
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      backend.handle(envelope("execute", alice, goodB), SESSION),
    ).resolves.toMatchObject({ status: 200 });
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(2);
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        preparedTransaction: txA,
        signatureBase64: goodA.signatureBase64,
        submissionId: opA.operationId,
      }),
    );
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({
        preparedTransaction: txB,
        signatureBase64: goodB.signatureBase64,
        submissionId: opB.operationId,
      }),
    );
  });

  it("answers 4200 for a read the participant does not serve, so the caller falls back", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    for (const status of [404, 405, 501]) {
      ledger.mocks.read.mockRejectedValueOnce({ status });
      await expect(
        backend.handle(
          envelope("ledgerApi", alice, {
            requestMethod: "post",
            resource: ACS_PAGE,
            body: acsBody(alice.partyId),
          }),
          SESSION,
        ),
      ).resolves.toMatchObject({ body: { error: { code: 4200 } } });
    }
  });

  it("bounds commands and disclosed contracts", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({
      ledger,
      authorizeCommand: () => true,
    });
    let deep: Record<string, unknown> = {};
    for (let level = 0; level < 70; level += 1) deep = { value: deep };
    const blob = "a".repeat(800_000);
    const refused: unknown[] = [
      {
        commandId: "c",
        command: {
          ExerciseCommand: { ...mintOfferCommand().ExerciseCommand, deep },
        },
      },
      {
        commandId: "c",
        command: {
          ExerciseCommand: {
            ...mintOfferCommand().ExerciseCommand,
            big: "x".repeat(300_000),
          },
        },
      },
      {
        commandId: "c",
        command: mintOfferCommand(),
        disclosedContracts: [1, 2, 3].map(() => ({ createdEventBlob: blob })),
      },
      // Each blob needs the contract id that authenticates it and names it in the approval.
      {
        commandId: "c",
        command: mintOfferCommand(),
        disclosedContracts: [{ createdEventBlob: "AAAA" }],
      },
      {
        commandId: "c",
        command: mintOfferCommand(),
        disclosedContracts: [
          { templateId: MINT_OFFER, createdEventBlob: "AAAA" },
        ],
      },
    ];
    for (const params of refused) {
      await expect(
        backend.handle(envelope("prepare", alice, params), SESSION),
      ).resolves.toMatchObject({
        status: 400,
        body: { error: { code: -32602 } },
      });
    }
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
    await expect(
      backend.handle(
        { ...envelope("prepare", alice, {}), op: "x".repeat(5_000) },
        SESSION,
      ),
    ).resolves.toMatchObject({
      body: { error: { code: -32601, message: "Unknown operation." } },
    });
  });

  it("forwards only the allowlisted reads, filtered to the caller's party", async () => {
    const { account: alice } = await account();
    const { account: bob } = await account("bob");
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const read = (requestMethod: string, resource: string, body?: unknown) =>
      backend.handle(
        envelope("ledgerApi", alice, {
          requestMethod,
          resource,
          ...(body === undefined ? {} : { body }),
        }),
        SESSION,
      );

    await expect(read("get", "/v2/state/ledger-end")).resolves.toEqual({
      status: 200,
      body: { result: { offset: 5 } },
    });
    const pageBody = acsBody(alice.partyId, { pageToken: "t1" });
    await expect(read("post", ACS_PAGE, pageBody)).resolves.toMatchObject({
      status: 200,
      body: { result: { activeAtOffset: 5 } },
    });
    const { maxPageSize: _size, ...unpaged } = acsBody(alice.partyId);
    await expect(
      read("post", "/v2/state/active-contracts", unpaged),
    ).resolves.toMatchObject({ status: 200, body: { result: [] } });
    const calls = ledger.mocks.read.mock.calls.map(([input]) => input);
    expect(calls.map((input) => input.resource)).toEqual([
      "/v2/state/ledger-end",
      ACS_PAGE,
      "/v2/state/active-contracts",
    ]);
    const forwarded = calls[1] as Extract<
      CantonLedgerRead,
      { requestMethod: "post" }
    >;
    expect(forwarded.body).toEqual(pageBody);
    expect(
      (forwarded.body["eventFormat"] as Record<string, unknown>)[
        "filtersByParty"
      ],
    ).not.toBe(pageBody.eventFormat.filtersByParty);

    const refusals: [unknown, number][] = [
      [acsBody(bob.partyId), 4100],
      [{ ...acsBody(alice.partyId), filter: {} }, 4100],
      [
        {
          ...acsBody(alice.partyId),
          eventFormat: {
            filtersByParty: {
              ...acsBody(alice.partyId).eventFormat.filtersByParty,
              ...acsBody(bob.partyId).eventFormat.filtersByParty,
            },
          },
        },
        4100,
      ],
      [{ ...acsBody(alice.partyId), filtersForAnyParty: {} }, -32602],
      [{ activeAtOffset: 5, maxPageSize: 200 }, -32602],
      [acsBody(alice.partyId, { maxPageSize: 1_001 }), -32602],
      [acsBody(alice.partyId, { unknown: 1 }), -32602],
      [acsBody(alice.partyId, { activeAtOffset: undefined }), -32602],
    ];
    for (const [body, code] of refusals) {
      await expect(read("post", ACS_PAGE, body)).resolves.toMatchObject({
        body: { error: { code } },
      });
    }
    const unpagedRefusals: [unknown, number][] = [
      [acsBody(alice.partyId), -32602],
      [{ ...unpaged, pageToken: "t1" }, -32602],
      [{ ...unpaged, activeAtOffset: undefined }, -32602],
      [
        {
          ...unpaged,
          eventFormat: {
            filtersByParty: {
              ...unpaged.eventFormat.filtersByParty,
              ...acsBody(bob.partyId).eventFormat.filtersByParty,
            },
          },
        },
        4100,
      ],
    ];
    for (const [body, code] of unpagedRefusals) {
      await expect(
        read("post", "/v2/state/active-contracts", body),
      ).resolves.toMatchObject({ body: { error: { code } } });
    }
    expect(ledger.mocks.read).toHaveBeenCalledTimes(3);
    for (const [method, resource] of [
      ["get", "/v2/state/ledger-end/../parties"],
      ["get", "/v2/parties"],
      ["post", "/v2/state/ledger-end"],
      ["get", "/v2/state/ledger-end?x=1"],
    ] as const) {
      await expect(read(method, resource)).resolves.toMatchObject({
        body: { error: { code: 4200 } },
      });
    }
    await expect(
      read("get", "/v2/state/ledger-end", { a: 1 }),
    ).resolves.toMatchObject({ body: { error: { code: -32602 } } });

    ledger.mocks.read.mockRejectedValueOnce({ status: 429 });
    await expect(read("get", "/v2/state/ledger-end")).resolves.toMatchObject({
      status: 429,
      body: { error: { code: -32005 } },
    });
  });

  it("rebuilds every read's filter for the caller's party, and bounds its query", async () => {
    const { account: alice } = await account();
    const { account: bob } = await account("bob");
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const read = (params: Record<string, unknown>) =>
      backend.handle(envelope("ledgerApi", alice, params), SESSION);
    const holding = acsBody(alice.partyId).eventFormat.filtersByParty[
      alice.partyId
    ] as { cumulative: unknown[] };
    const forwarded = () =>
      ledger.mocks.read.mock.calls.at(-1)?.[0] as Extract<
        CantonLedgerRead,
        { requestMethod: "post" }
      >;

    // A filter for any party (DA's ACSReader without parties) becomes the caller's own.
    await expect(
      read({
        requestMethod: "post",
        resource: "/v2/state/active-contracts",
        body: {
          activeAtOffset: 5,
          eventFormat: {
            filtersByParty: {},
            filtersForAnyParty: holding,
            verbose: false,
          },
        },
        query: { limit: 200 },
      }),
    ).resolves.toMatchObject({ status: 200 });
    expect(forwarded()).toEqual({
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: {
        activeAtOffset: 5,
        eventFormat: {
          filtersByParty: { [alice.partyId]: holding },
          verbose: false,
        },
      },
      query: { limit: 200 },
    });
    // An empty identifier list is a wildcard, and wins over a narrower filter it is given with.
    await read({
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: {
        activeAtOffset: 5,
        eventFormat: {
          filtersByParty: { [alice.partyId]: holding },
          filtersForAnyParty: { cumulative: [] },
        },
      },
      query: {},
    });
    expect(forwarded()).toEqual({
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: {
        activeAtOffset: 5,
        eventFormat: { filtersByParty: { [alice.partyId]: {} } },
      },
    });

    // Updates: the transactions' and reassignments' filters both rebuilt, the limit always sent.
    const updates = {
      beginExclusive: 3,
      endInclusive: 9,
      updateFormat: {
        includeTransactions: {
          eventFormat: { filtersForAnyParty: holding, verbose: true },
          transactionShape: "TRANSACTION_SHAPE_ACS_DELTA",
        },
        includeReassignments: {
          filtersByParty: { [alice.partyId]: {} },
        },
      },
    };
    await expect(
      read({
        requestMethod: "POST",
        resource: "/v2/updates",
        body: updates,
        query: { stream_idle_timeout_ms: "1000" },
      }),
    ).resolves.toMatchObject({ status: 200, body: { result: [] } });
    expect(forwarded()).toEqual({
      requestMethod: "post",
      resource: "/v2/updates",
      body: {
        beginExclusive: 3,
        endInclusive: 9,
        updateFormat: {
          includeTransactions: {
            eventFormat: {
              filtersByParty: { [alice.partyId]: holding },
              verbose: true,
            },
            transactionShape: "TRANSACTION_SHAPE_ACS_DELTA",
          },
          includeReassignments: { filtersByParty: { [alice.partyId]: {} } },
        },
      },
      query: { stream_idle_timeout_ms: 1000, limit: 1_000 },
    });
    await read({
      requestMethod: "post",
      resource: "/v2/updates",
      body: { ...updates, endInclusive: undefined },
      query: { limit: 25 },
    });
    expect(forwarded().query).toEqual({ limit: 25 });

    const calls = ledger.mocks.read.mock.calls.length;
    const refusals: [Record<string, unknown>, number][] = [
      // Another party's filter is refused, never answered for the caller instead.
      [
        {
          ...updates,
          updateFormat: {
            includeTransactions: {
              eventFormat: { filtersByParty: { [bob.partyId]: holding } },
              transactionShape: "TRANSACTION_SHAPE_ACS_DELTA",
            },
          },
        },
        4100,
      ],
      [{ ...updates, filter: {} }, 4100],
      [{ ...updates, beginExclusive: -1 }, -32602],
      [{ ...updates, beginExclusive: undefined }, -32602],
      [{ ...updates, endInclusive: 2 }, -32602],
      [{ ...updates, verbose: true }, -32602],
      [{ ...updates, updateFormat: {} }, -32602],
      [
        {
          ...updates,
          updateFormat: {
            includeTopologyEvents: {
              includeParticipantAuthorizationEvents: { parties: [] },
            },
          },
        },
        -32602,
      ],
      [
        {
          ...updates,
          updateFormat: {
            includeTransactions: {
              eventFormat: { filtersForAnyParty: holding },
              transactionShape: "TRANSACTION_SHAPE_ANY",
            },
          },
        },
        -32602,
      ],
      [
        {
          ...updates,
          updateFormat: {
            includeTransactions: {
              eventFormat: {},
              transactionShape: "TRANSACTION_SHAPE_ACS_DELTA",
            },
          },
        },
        -32602,
      ],
      [
        {
          ...updates,
          updateFormat: {
            includeReassignments: {
              filtersForAnyParty: { cumulative: "all" },
            },
          },
        },
        -32602,
      ],
    ];
    for (const [body, code] of refusals) {
      await expect(
        read({ requestMethod: "post", resource: "/v2/updates", body }),
      ).resolves.toMatchObject({ body: { error: { code } } });
    }
    for (const query of [
      { limit: 0 },
      { limit: 1_001 },
      { limit: 1.5 },
      { stream_idle_timeout_ms: 30_001 },
      { other: 1 },
      [],
    ]) {
      await expect(
        read({
          requestMethod: "post",
          resource: "/v2/updates",
          body: updates,
          query,
        }),
      ).resolves.toMatchObject({ body: { error: { code: -32602 } } });
    }
    // The paged read pages with its body only, and ledger-end takes no query.
    await expect(
      read({
        requestMethod: "post",
        resource: ACS_PAGE,
        body: acsBody(alice.partyId),
        query: { limit: 5 },
      }),
    ).resolves.toMatchObject({ body: { error: { code: -32602 } } });
    await expect(
      read({
        requestMethod: "get",
        resource: "/v2/state/ledger-end",
        query: { limit: 5 },
      }),
    ).resolves.toMatchObject({ body: { error: { code: -32602 } } });
    await expect(
      read({
        requestMethod: "get",
        resource: "/v2/state/ledger-end",
        path: {},
      }),
    ).resolves.toMatchObject({ body: { error: { code: 4200 } } });
    expect(ledger.mocks.read).toHaveBeenCalledTimes(calls);
  });

  it("caps a paged read that omits maxPageSize at the configured page size", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const { maxPageSize: _size, ...withoutSize } = acsBody(alice.partyId);
    await expect(
      backend.handle(
        envelope("ledgerApi", alice, {
          requestMethod: "post",
          resource: ACS_PAGE,
          body: withoutSize,
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({ status: 200 });
    const forwarded = ledger.mocks.read.mock.calls[0]?.[0] as Extract<
      CantonLedgerRead,
      { requestMethod: "post" }
    >;
    expect(forwarded.body["maxPageSize"]).toBe(1_000);
  });

  it("refuses a command ID with surrounding whitespace", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    for (const commandId of [" cmd", "cmd ", "cmd\n"]) {
      await expect(
        backend.handle(
          envelope("prepare", alice, {
            commandId,
            commands: [mintOfferCommand()],
          }),
          SESSION,
        ),
        JSON.stringify(commandId),
      ).resolves.toMatchObject({ body: { error: { code: -32602 } } });
    }
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
  });

  it("maps CIP-0103 codes to HTTP statuses", () => {
    expect(
      [-32700, -32600, -32602, -32000, -32601, 4100, -32005, 4001, -32003].map(
        cantonPrivyRpcHttpStatus,
      ),
    ).toEqual([400, 400, 400, 400, 404, 401, 429, 500, 500]);
  });

  it("normalizes the account key before comparing it", async () => {
    const { account: alice } = await account();
    const resolveAccount = vi.fn(
      async (_auth: string, claimed: Cip103Account) => ({
        partyId: claimed.partyId,
        publicKeyDer: alice.publicKeyDer,
      }),
    );
    const { backend } = await createBackend({ resolveAccount });
    await expect(
      backend.handle(
        envelope(
          "ledgerApi",
          {
            partyId: alice.partyId,
            publicKeyDer: encodeCantonPublicKey(alice.publicKeyDer),
          },
          { requestMethod: "get", resource: "/v2/state/ledger-end" },
        ),
        SESSION,
      ),
    ).resolves.toMatchObject({ status: 200 });
  });
});

describe("server provider", () => {
  async function managedSetup(
    options: {
      readonly allowMessage?: (message: string) => boolean;
      readonly policy?: Parameters<typeof allowAllPolicy>[0];
      readonly ledger?: ReturnType<typeof createTestLedger>;
      readonly now?: () => number;
      readonly signal?: AbortSignal;
      readonly existing?: boolean;
      readonly ttlMs?: number;
      readonly maxPreparedTtlMs?: number;
      readonly policyIds?: readonly [string, ...string[]];
      readonly auth?: TestAuth | ((account: Cip103Account) => TestAuth);
      readonly partyId?: (
        key: Awaited<ReturnType<typeof createEd25519Key>>,
      ) => string;
      readonly authorizeCommand?: (input: DecideInput<TestAuth>) => boolean;
      readonly hashingSchemeVersion?: "HASHING_SCHEME_VERSION_V2";
    } = {},
  ) {
    const key = await createEd25519Key("treasury");
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: options.existing ?? true,
      ...(options.policyIds ? { policyIds: options.policyIds } : {}),
    });
    const policy = allowAllPolicy(options.policy ?? {});
    const resolveAccount = vi.fn(
      async (
        auth: TestAuth,
        claimed: Cip103Account,
        _op: CantonPrivyOperation,
      ) =>
        auth.type === "managed" &&
        encodeCantonPublicKey(auth.publicKeyDer) === claimed.publicKeyDer
          ? claimed
          : null,
    );
    const authorizeCommand = vi.fn(
      options.authorizeCommand ??
        ruleCheck(Object.values(TOKEN_WALLET_ACTIONS)),
    );
    const { backend, ledger } = await createTestBackend({
      ...(options.ledger ? { ledger: options.ledger } : {}),
      ...(options.now ? { now: options.now } : {}),
      ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
      ...(options.hashingSchemeVersion !== undefined
        ? { hashingSchemeVersion: options.hashingSchemeVersion }
        : {}),
      policy: { account: resolveAccount, commands: decide(authorizeCommand) },
    });
    const wallet = managedWallet(authorizationKey, adapter, { policy });
    const create = () =>
      createManagedProvider({
        wallet,
        audience: AUDIENCE,
        partyId: options.partyId ? options.partyId(key) : key.partyId,
        networkId: "canton:devnet",
        backend,
        auth: options.auth ?? {
          type: "managed",
          publicKeyDer: key.publicKeyDer,
        },
        ...(options.allowMessage ? { allowMessage: options.allowMessage } : {}),
        ...(options.now ? { now: options.now } : {}),
        ...(options.signal ? { signal: options.signal } : {}),
        ...(options.maxPreparedTtlMs !== undefined
          ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
          : {}),
      });
    return {
      key,
      adapter,
      policy,
      wallet,
      backend,
      ledger,
      resolveAccount,
      authorizeCommand,
      create,
    };
  }

  it("prepares, has the policy approve the prepared transaction, raw-signs and executes", async () => {
    const setup = await managedSetup();
    const provider = await setup.create();
    await expect(provider.request({ method: "status" })).resolves.toMatchObject(
      {
        provider: { providerType: "remote", walletKind: "server" },
      },
    );
    const events: string[] = [];
    provider.on("txChanged", (event) =>
      events.push((event as { status: string }).status),
    );
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-m" })),
    ).resolves.toEqual({
      tx: {
        status: "executed",
        commandId: "cmd-m",
        payload: { updateId: "update-1", completionOffset: 42 },
      },
    });
    expect(events).toEqual(["pending", "signed", "executed"]);
    expect(setup.policy.authorize).toHaveBeenCalledTimes(1);
    const intent = (setup.policy.authorize as ReturnType<typeof vi.fn>).mock
      .calls[0]?.[0] as CantonPrivySigningIntent;
    expect(intent).toMatchObject({
      kind: "transaction",
      partyId: setup.key.partyId,
      commandId: "cmd-m",
      commands: [mintOfferCommand()],
      prepared: { purpose: "interactive-submission", requestId: "cmd-m" },
    });
    expect(
      intent.kind === "transaction" && "bindingToken" in intent.prepared,
    ).toBe(false);
    expect(setup.adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({
        walletId: "wallet-1",
        authorizationKeyRef: "ssm://stage/canton-key",
        idempotencyKey: expect.stringMatching(/^privy_raw_sign_/u) as unknown,
      }),
    );
    // The same backend checks as a user caller: the account per op, the command rule with the caller's auth.
    expect(setup.resolveAccount.mock.calls.map((call) => call[2])).toEqual([
      "prepare",
      "execute",
    ]);
    expect(setup.authorizeCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        caller: { type: "managed", publicKeyDer: setup.key.publicKeyDer },
        command: mintOfferCommand(),
      }),
    );
  });

  it("shows the policy the package preference and synchronizer that prepare used", async () => {
    // The backend's command rule passes the preference here, so only the managed policy decides.
    const setup = await managedSetup({
      authorizeCommand: acceptPreference(["older-vetted-package"]),
      policy: {
        authorize: vi.fn<PrivyServerWalletPolicy["authorize"]>(
          async (intent) =>
            intent.kind === "transaction" &&
            intent.packageIdSelectionPreference !== undefined
              ? { allow: false, reason: "unexpected package preference" }
              : { allow: true, decisionId: "decision-1" },
        ),
      },
    });
    const provider = await setup.create();
    await expect(
      provider.request(
        prepareExecute({
          commandId: "cmd-pref",
          synchronizerId: "explicit::1220",
          packageIdSelectionPreference: ["older-vetted-package"],
        }),
      ),
    ).rejects.toMatchObject({
      code: -32000,
      category: "not-allowed",
      outcome: "not-submitted",
      data: {
        commandId: "cmd-pref",
        submitted: false,
        backendCode: "MANAGED_POLICY_DENIED",
      },
    });
    expect(setup.policy.authorize).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "transaction",
        synchronizerId: "explicit::1220",
        packageIdSelectionPreference: ["older-vetted-package"],
      }),
      expect.anything(),
    );
    expect(setup.authorizeCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        synchronizerId: "explicit::1220",
        packageIdSelectionPreference: ["older-vetted-package"],
      }),
    );
    expect(setup.ledger.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({
        packageIdSelectionPreference: ["older-vetted-package"],
      }),
    );
    expect(setup.adapter.rawSign).not.toHaveBeenCalled();
    expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();

    // With the default rules the backend refuses the preference before anything is prepared.
    const strict = await managedSetup();
    await expect(
      (await strict.create()).request(
        prepareExecute({ packageIdSelectionPreference: ["other-package"] }),
      ),
    ).rejects.toMatchObject({
      code: -32000,
      message: "Command not allowed.",
      data: { submitted: false },
    });
    expect(strict.ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(strict.policy.authorize).not.toHaveBeenCalled();
  });

  it.each([
    ["PRIVY_UNAVAILABLE", true],
    ["PRIVY_UNAVAILABLE", false],
    ["AUTHORIZATION_KEY_UNAVAILABLE", true],
  ] as const)(
    "keeps %s with retryable %s when a server wallet cannot sign, for a transaction and a message",
    async (code, retryable) => {
      const setup = await managedSetup({ allowMessage: () => true });
      setup.adapter.rawSign.mockRejectedValue(
        new CantonPrivyError(code, "raw-sign", "Down.", { retryable }),
      );
      const provider = await setup.create();
      for (const [request, rpcCode] of [
        [prepareExecute(), -32000],
        [
          {
            method: "signMessage",
            params: { message: ownershipMessage(setup.key.partyId) },
          },
          -32603,
        ],
      ] as const) {
        const error: unknown = await provider
          .request(request)
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({
          code: rpcCode,
          outcome: "not-submitted",
          category: "unavailable",
          data: { submitted: false, backendCode: code, retryable },
        });
        expect(toCantonPrivyError(error)).toMatchObject({
          code,
          category: "unavailable",
          outcome: "not-submitted",
          retryable,
        });
      }
      expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    },
  );

  it("reads through the backend in-process, pinned to the managed party", async () => {
    const setup = await managedSetup();
    const provider = await setup.create();
    const { maxPageSize: _size, ...body } = acsBody(setup.key.partyId);
    await expect(
      provider.request({
        method: "ledgerApi",
        params: {
          requestMethod: "POST",
          resource: "/v2/state/active-contracts",
          body,
        },
      }),
    ).resolves.toEqual({ offset: 5 });
    expect(setup.ledger.read).toHaveBeenCalledWith(
      expect.objectContaining({
        requestMethod: "post",
        resource: "/v2/state/active-contracts",
      }),
      { signal: expect.any(AbortSignal) as AbortSignal },
    );
    expect(setup.resolveAccount).toHaveBeenCalledWith(
      { type: "managed", publicKeyDer: setup.key.publicKeyDer },
      expect.objectContaining({ partyId: setup.key.partyId }),
      "ledgerApi",
    );

    // A filter naming another party is refused, and nothing reaches the ledger.
    setup.ledger.read.mockClear();
    const other = await createEd25519Key("other");
    await expect(
      provider.request({
        method: "ledgerApi",
        params: {
          requestMethod: "post",
          resource: "/v2/state/active-contracts",
          body: { ...body, eventFormat: acsBody(other.partyId).eventFormat },
        },
      }),
    ).rejects.toMatchObject({ code: 4100 });
    expect(setup.ledger.read).not.toHaveBeenCalled();

    // A ledger failure passes through as the user provider's does.
    setup.ledger.read.mockRejectedValueOnce({
      code: -32001,
      message: "not found",
    });
    await expect(
      provider.request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
      }),
    ).rejects.toMatchObject({ code: -32001, message: "not found" });

    // A read pending when the provider's signal aborts answers 4900.
    const controller = new AbortController();
    const aborting = await managedSetup({ signal: controller.signal });
    aborting.ledger.read.mockImplementationOnce(
      () => new Promise(() => undefined),
    );
    const pending = (await aborting.create()).request({
      method: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
    });
    await vi.waitFor(() => {
      expect(aborting.ledger.read).toHaveBeenCalled();
    });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: 4900 });
  });

  it("reports a policy denial as -32000 not-allowed (never 4001) and a policy failure as -32000, signing nothing", async () => {
    const denied = await managedSetup({
      policy: { authorize: async () => ({ allow: false, reason: "no" }) },
    });
    const provider = await denied.create();
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-d" })),
    ).rejects.toMatchObject({
      code: -32000,
      category: "not-allowed",
      data: {
        commandId: "cmd-d",
        submitted: false,
        category: "not-allowed",
        backendCode: "MANAGED_POLICY_DENIED",
      },
    });
    expect(denied.adapter.rawSign).not.toHaveBeenCalled();
    expect(denied.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();

    for (const authorize of [
      async () => {
        throw new Error("policy service down");
      },
      async () => ({ allow: "yes" }) as never,
    ]) {
      const broken = await managedSetup({ policy: { authorize } });
      await expect(
        (await broken.create()).request(prepareExecute()),
      ).rejects.toMatchObject({ code: -32000, data: { submitted: false } });
      expect(broken.adapter.rawSign).not.toHaveBeenCalled();
    }
  });

  it("never creates a wallet, and refuses a party of another key", async () => {
    const missing = await managedSetup({ existing: false });
    await expect(missing.create()).rejects.toMatchObject({
      code: "MANAGED_WALLET_REQUIRES_RECOVERY",
    });
    expect(missing.adapter.createWallet).not.toHaveBeenCalled();

    const other = await createEd25519Key("bob");
    const mismatched = await managedSetup({ partyId: () => other.partyId });
    await expect(mismatched.create()).rejects.toMatchObject({
      code: "WALLET_PUBLIC_KEY_MISMATCH",
    });
  });

  it("calls the function-form auth only after the wallet passed its checks", async () => {
    const auth = vi.fn((account: Cip103Account) => ({
      type: "managed" as const,
      publicKeyDer: account.publicKeyDer,
    }));
    const wrongPolicySet = await managedSetup({
      auth,
      policyIds: ["another-policy"],
    });
    await expect(wrongPolicySet.create()).rejects.toMatchObject({
      code: "WALLET_POLICY_MISMATCH",
    });
    expect(auth).not.toHaveBeenCalled();

    const ok = await managedSetup({ auth });
    await (await ok.create()).request(prepareExecute());
    expect(auth).toHaveBeenCalledTimes(1);
    expect(auth).toHaveBeenCalledWith({
      partyId: ok.key.partyId,
      publicKeyDer: encodeCantonPublicKey(ok.key.publicKeyDer),
    });
  });

  it("checks the wallet adapter and policy are functions at creation", async () => {
    const setup = await managedSetup();
    await expect(
      createManagedProvider({
        wallet: {
          ...setup.wallet,
          policy: { ...setup.wallet.policy, authorize: undefined as never },
        },
        audience: AUDIENCE,
        partyId: setup.key.partyId,
        networkId: "canton:devnet",
        backend: setup.backend,
        auth: { type: "managed", publicKeyDer: setup.key.publicKeyDer },
      }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_INVALID" });
    for (const missing of [
      "findWalletByExternalId",
      "createWallet",
      "rawSign",
    ] as const) {
      await expect(
        createManagedProvider({
          wallet: {
            ...setup.wallet,
            privy: { ...setup.adapter, [missing]: undefined as never },
          },
          audience: AUDIENCE,
          partyId: setup.key.partyId,
          networkId: "canton:devnet",
          backend: setup.backend,
          auth: { type: "managed", publicKeyDer: setup.key.publicKeyDer },
        }),
        missing,
      ).rejects.toThrowError(/wallet\.privy/u);
    }
    expect(setup.adapter.findWalletByExternalId).not.toHaveBeenCalled();
  });

  it("refuses a wallet with no authorization key, before Privy, without leaking it", async () => {
    const setup = await managedSetup();
    const real = setup.wallet.authorizationKey;
    const secretRef = "ssm://stage/secret-ref-XYZ";
    const values: unknown[] = [
      undefined,
      null,
      {},
      "ssm://stage/secret-ref-XYZ",
      { keyRef: secretRef },
      { publicKeyDer: real.publicKeyDer },
      { keyRef: "", publicKeyDer: real.publicKeyDer },
      { keyRef: "   ", publicKeyDer: real.publicKeyDer },
      { keyRef: secretRef, publicKeyDer: "" },
      { keyRef: secretRef, publicKeyDer: "   " },
      { keyRef: secretRef, publicKeyDer: "not base64!" },
    ];
    for (const authorizationKey of values) {
      const error = await createManagedProvider({
        wallet: {
          ...setup.wallet,
          authorizationKey: authorizationKey as never,
        },
        audience: AUDIENCE,
        partyId: setup.key.partyId,
        networkId: "canton:devnet",
        backend: setup.backend,
        auth: { type: "managed", publicKeyDer: setup.key.publicKeyDer },
      }).catch((caught: unknown) => caught);
      const name = JSON.stringify(authorizationKey) ?? "undefined";
      expect(error, name).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        phase: "authorization-key",
        retryable: false,
      });
      const text = `${String((error as Error).message)}\n${JSON.stringify(toSafeCantonPrivyError(error))}`;
      expect(text, name).not.toContain("secret-ref-XYZ");
      expect(text, name).not.toContain(real.publicKeyDer);
    }
    expect(setup.adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(setup.adapter.createWallet).not.toHaveBeenCalled();
    expect(setup.adapter.rawSign).not.toHaveBeenCalled();
    expect(setup.wallet.policy.authorize).not.toHaveBeenCalled();
    expect(setup.ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("signs a message only when allowMessage and the policy both allow it", async () => {
    const message = ownershipMessage("treasury::1220");
    const without = await managedSetup();
    await expect(
      (await without.create()).request({
        method: "signMessage",
        params: { message },
      }),
    ).rejects.toMatchObject({ code: -32602 });
    expect(without.policy.authorize).not.toHaveBeenCalled();
    expect(without.adapter.rawSign).not.toHaveBeenCalled();

    const allowed = await managedSetup({ allowMessage: () => true });
    const result = (await (
      await allowed.create()
    ).request({
      method: "signMessage",
      params: { message },
    })) as { signature: string };
    await expect(
      verifyEd25519(
        allowed.key.publicKeyDer,
        new TextEncoder().encode(message),
        result.signature,
      ),
    ).resolves.toBe(true);
    expect(allowed.policy.authorize).toHaveBeenCalledWith(
      { kind: "message", partyId: allowed.key.partyId, message },
      expect.any(Object),
    );
    expect(allowed.adapter.rawSign).toHaveBeenCalledWith(
      expect.objectContaining({
        idempotencyKey: expect.stringMatching(
          // The stable-ID prefix is capped at 20 characters.
          /^privy_raw_sign_messa_/u,
        ) as unknown,
      }),
    );

    const policyDenies = await managedSetup({
      allowMessage: () => true,
      policy: {
        authorize: async (intent) =>
          intent.kind === "message"
            ? { allow: false, reason: "no messages" }
            : { allow: true, decisionId: "d" },
      },
    });
    await expect(
      (await policyDenies.create()).request({
        method: "signMessage",
        params: { message },
      }),
    ).rejects.toMatchObject({
      code: -32000,
      category: "not-allowed",
      data: { backendCode: "MANAGED_POLICY_DENIED" },
    });
    expect(policyDenies.adapter.rawSign).not.toHaveBeenCalled();
  });

  it("refuses a 34-byte hash-shaped message for both wallet kinds", async () => {
    // A multi-hash: 0x12 0x20 and 32 bytes, as a string.
    const hashShaped = String.fromCharCode(
      0x12,
      0x20,
      ...new Array<number>(32).fill(0xab),
    );
    const managed = await managedSetup({ allowMessage: () => true });
    const user = await setup();
    for (const provider of [await managed.create(), user.provider]) {
      await expect(
        provider.request({
          method: "signMessage",
          params: { message: hashShaped },
        }),
      ).rejects.toMatchObject({ code: -32602 });
    }
    expect(managed.adapter.rawSign).not.toHaveBeenCalled();
    expect(user.privy.signRawHash).not.toHaveBeenCalled();
  });

  it("answers 4900 for an abort before submission and -32002 for one during execute", async () => {
    const beforeController = new AbortController();
    let asked = false;
    const before = await managedSetup({
      signal: beforeController.signal,
      policy: {
        authorize: () => {
          asked = true;
          return new Promise(() => undefined);
        },
      },
    });
    const pending = (await before.create()).request(prepareExecute());
    await vi.waitFor(() => expect(asked).toBe(true));
    beforeController.abort();
    await expect(pending).rejects.toMatchObject({
      code: 4900,
      data: { submitted: false },
    });
    expect(before.adapter.rawSign).not.toHaveBeenCalled();

    const duringController = new AbortController();
    const ledger = createTestLedger();
    let executing = false;
    ledger.executeSubmissionAndWait.mockImplementation(() => {
      executing = true;
      return new Promise(() => undefined);
    });
    const during = await managedSetup({
      signal: duringController.signal,
      ledger,
    });
    const provider = await during.create();
    const events: string[] = [];
    provider.on("txChanged", (event) =>
      events.push((event as { status: string }).status),
    );
    const executed = provider.request(prepareExecute({ commandId: "cmd-x" }));
    await vi.waitFor(() => expect(executing).toBe(true));
    duringController.abort();
    const failure = await executed.then(
      () => undefined,
      (error: unknown) => error as CantonProviderError,
    );
    expect(failure).toMatchObject({
      code: -32002,
      data: { commandId: "cmd-x" },
    });
    expect(failure?.data?.["submitted"]).toBeUndefined();
    expect(events).toEqual(["pending", "signed"]);
  });

  it("answers 4900, not submitted, when a 'signed' listener disconnects before execute is dispatched", async () => {
    const setup = await managedSetup();
    const provider = await setup.create();
    provider.on("txChanged", (event) => {
      if ((event as { status: string }).status === "signed") {
        void provider.request({ method: "disconnect" });
      }
    });
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-d" })),
    ).rejects.toMatchObject({
      code: 4900,
      data: { commandId: "cmd-d", submitted: false },
    });
    expect(setup.resolveAccount.mock.calls.map((call) => call[2])).toEqual([
      "prepare",
    ]);
    expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("changes the raw-sign idempotency key when the expiry changes", async () => {
    let clock = Date.now();
    const ledger = createTestLedger();
    // Under V2, so the same prepared transaction (and hash) serves both: V3 signs the expiry into the transaction.
    const setup = await managedSetup({
      ledger,
      now: () => clock,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    // The same prepared transaction (and hash) every time: only the expiry differs between the two signatures.
    const same = await buildPreparedTransaction({
      partyId: setup.key.partyId,
      commandId: "cmd-1",
    });
    ledger.prepareSubmission.mockImplementation(async () => same);
    const provider = await setup.create();
    await provider.request(prepareExecute({ commandId: "cmd-1" }));
    clock += 1_000;
    // Same payload, same operation: the replay store refuses the second execute, but it was signed anew.
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-1" })),
    ).rejects.toMatchObject({ code: -32002 });
    const calls = setup.adapter.rawSign.mock.calls.map((call) => call[0]);
    expect(calls).toHaveLength(2);
    expect(calls[0]?.payloadHex).toBe(calls[1]?.payloadHex);
    expect(calls[0]?.expiresAtMs).not.toBe(calls[1]?.expiresAtMs);
    expect(calls[0]?.idempotencyKey).not.toBe(calls[1]?.idempotencyKey);
  });

  it("accepts a 24-hour operation with maxPreparedTtlMs at the ceiling, and refuses one out of range at construction", async () => {
    const long = await managedSetup({
      ttlMs: MAX_PREPARED_TTL_MS,
      maxPreparedTtlMs: MAX_PREPARED_TTL_MS,
    });
    await expect(
      (await long.create()).request(prepareExecute({ commandId: "cmd-24h" })),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    // The default provider refuses the same lifetime: deny by default.
    const strict = await managedSetup({
      ttlMs: MAX_PREPARED_TTL_MS,
    });
    await expect(
      (await strict.create()).request(prepareExecute({ commandId: "cmd-24h" })),
    ).rejects.toMatchObject({
      code: -32000,
      data: { commandId: "cmd-24h", submitted: false },
    });
    expect(strict.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    for (const maxPreparedTtlMs of [MAX_PREPARED_TTL_MS + 1, 0]) {
      const bad = await managedSetup({ maxPreparedTtlMs });
      await expect(bad.create()).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
  });
});

describe("wallet kind", () => {
  it("is required, exact and checked by every entry function", async () => {
    const key = await createEd25519Key();
    const authorizationKey = await createAuthorizationKey();
    const privy = privyWallet({
      ...(await createKey()),
    });
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: true,
    });
    const user = userWallet(privy);
    const managed = managedWallet(authorizationKey, adapter);
    const { backend } = await createTestBackend();
    const client = { call: vi.fn() } as unknown as CantonPrivyTransport;
    const auth: TestAuth = {
      type: "managed",
      publicKeyDer: key.publicKeyDer,
    };
    const withoutKind = <T extends { kind: string }>(wallet: T) => {
      const { kind: _kind, ...rest } = wallet;
      return rest;
    };
    const browserEntries = [
      (wallet: unknown) =>
        createCantonPrivyProvider({
          wallet: wallet as never,
          audience: AUDIENCE,
          partyId: key.partyId,
          networkId: "canton:devnet",
          transport: client,
        }),
      (wallet: unknown) =>
        onboardUserParty({
          wallet: wallet as never,
          audience: AUDIENCE,
          transport: client,
          requestId: "r",
          partyHint: "alice",
        }),
    ];
    const serverEntries = [
      (wallet: unknown) =>
        createManagedProvider({
          wallet: wallet as never,
          audience: AUDIENCE,
          partyId: key.partyId,
          networkId: "canton:devnet",
          backend,
          auth,
        }),
      (wallet: unknown) =>
        onboardManagedParty({
          wallet: wallet as never,
          allowCreate: false,
          audience: AUDIENCE,
          backend,
          auth,
          requestId: "r",
          partyHint: "alice",
        }),
    ];
    for (const entry of browserEntries) {
      for (const wallet of [
        withoutKind(user),
        managed,
        { ...user, kind: "User-Signed" },
        undefined,
      ]) {
        await expect(entry(wallet)).rejects.toMatchObject({
          code: "WALLET_KIND_UNSUPPORTED",
        });
      }
      await expect(entry(managed)).rejects.toThrowError(/signs on the server/u);
    }
    for (const entry of serverEntries) {
      for (const wallet of [
        withoutKind(managed),
        user,
        { ...managed, kind: "Privy-Managed" },
        undefined,
      ]) {
        await expect(entry(wallet)).rejects.toMatchObject({
          code: "WALLET_KIND_UNSUPPORTED",
        });
      }
    }
    expect(adapter.findWalletByExternalId).not.toHaveBeenCalled();
    expect(client.call).not.toHaveBeenCalled();
  });
});

describe("CIP-0103 backend onboarding", () => {
  async function prepareParty(
    backend: Backend,
    account: Cip103Account,
    partyHint = account.partyId.split("::")[0] ?? "",
    requestId = "party-1",
  ) {
    return backend.handle(
      envelope("prepareParty", account, { requestId, partyHint }),
      SESSION,
    );
  }

  it("prepares the topology multi-hash under the party policy, then allocates, and a repeat reports already-existed", async () => {
    const { key, account: alice } = await account();
    const partyLedger = createPartyLedger();
    const resolveAccount = vi.fn(
      async (
        _auth: string,
        claimed: Cip103Account,
        _op: CantonPrivyOperation,
      ) => claimed,
    );
    const store = createInMemoryCantonPrivyReplayStore();
    const replayStore = { claim: vi.fn(store.claim) };
    const { backend } = await createBackend({
      partyLedger,
      resolveAccount,
      replayStore,
    });
    const prepared = await prepareParty(backend, alice);
    expect(prepared).toMatchObject({
      status: 200,
      body: {
        result: {
          purpose: "external-party-topology",
          requestId: "party-1",
          partyId: alice.partyId,
          payloadHex: expect.stringMatching(/^1220/u) as unknown,
          context: { partyHint: "alice" },
        },
      },
    });
    expect(partyLedger.generateTopology).toHaveBeenCalledWith({
      partyHint: "alice",
      publicKeyDer: encodeCantonPublicKey(alice.publicKeyDer),
      publicKeyFingerprint: fingerprintEd25519PublicKey(alice.publicKeyDer),
      synchronizerId: SYNCHRONIZER,
    });
    const op = (prepared.body as { result: { payloadHex: string } }).result as {
      operationId: string;
      requestId: string;
      bindingToken: string;
      payloadHex: string;
    };
    const submission = await signedSubmission(key, op, op.payloadHex);
    await expect(
      backend.handle(envelope("allocateParty", alice, submission), SESSION),
    ).resolves.toMatchObject({
      status: 200,
      body: {
        result: {
          operationId: op.operationId,
          requestId: "party-1",
          partyId: alice.partyId,
          outcome: "created",
        },
      },
    });
    // The participant's own topology, and the backend's own hash of it.
    const generated = await (partyLedger.generateTopology.mock.results[0]
      ?.value as ReturnType<CantonPartyPort["generateTopology"]>);
    expect(partyLedger.allocate).toHaveBeenCalledWith(
      expect.objectContaining({
        partyId: alice.partyId,
        multiHashHex: generated.multiHashHex,
        topologyTransactions: generated.topologyTransactions,
        submissionId: op.operationId,
      }),
    );
    // A repeat is not claimed in the replay store: it reaches the idempotent allocation, which reports the party.
    await expect(
      backend.handle(envelope("allocateParty", alice, submission), SESSION),
    ).resolves.toMatchObject({
      status: 200,
      body: {
        result: { operationId: op.operationId, outcome: "already-existed" },
      },
    });
    expect(partyLedger.allocate).toHaveBeenCalledTimes(2);
    expect(replayStore.claim).not.toHaveBeenCalled();
    expect(resolveAccount.mock.calls.map((call) => call[2])).toEqual([
      "prepareParty",
      "allocateParty",
      "allocateParty",
    ]);
  });

  it("lets a repeated topology with the same multi-hash reach the ledger, and still refuses a transaction replay", async () => {
    const { key, account: alice } = await account();
    const partyLedger = createPartyLedger();
    const ledger = createLedger();
    const { backend } = await createBackend({ partyLedger, ledger });
    const allocate = async (requestId: string) => {
      const prepared = (await prepareParty(backend, alice, "alice", requestId))
        .body as {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      };
      return backend.handle(
        envelope(
          "allocateParty",
          alice,
          await signedSubmission(key, prepared.result),
        ),
        SESSION,
      );
    };
    const first = await allocate("party-1");
    const retry = await allocate("party-2");
    expect(first).toMatchObject({ body: { result: { outcome: "created" } } });
    expect(retry).toMatchObject({
      status: 200,
      body: {
        result: {
          operationId: (first.body as { result: { operationId: string } })
            .result.operationId,
          requestId: "party-2",
          outcome: "already-existed",
        },
      },
    });

    const prepared = (await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd",
        commands: [mintOfferCommand()],
      }),
      SESSION,
    )) as {
      body: {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      };
    };
    const submission = await signedSubmission(key, prepared.body.result);
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      backend.handle(envelope("execute", alice, submission), SESSION),
    ).resolves.toMatchObject({ body: { error: { code: -32002 } } });
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses onboarding it does not offer, a party it does not allow and a hint of another party", async () => {
    const { account: alice } = await account();
    const without = await createBackend({ partyLedger: null });
    for (const op of ["prepareParty", "allocateParty"]) {
      await expect(
        without.backend.handle(envelope(op, alice, {}), SESSION),
      ).resolves.toMatchObject({
        status: 404,
        body: { error: { code: -32601 } },
      });
    }
    const denied = await createBackend({ authorizeParty: () => false });
    await expect(prepareParty(denied.backend, alice)).resolves.toMatchObject({
      status: 400,
      body: { error: { code: -32000 } },
    });
    expect(denied.partyLedger?.generateTopology).not.toHaveBeenCalled();
    const failing = await createBackend({
      authorizeParty: () => {
        throw new Error("down");
      },
    });
    await expect(prepareParty(failing.backend, alice)).resolves.toMatchObject({
      body: { error: { code: -32603 } },
    });
    const { backend } = await createBackend();
    await expect(prepareParty(backend, alice, "bob")).resolves.toMatchObject({
      body: { error: { code: -32602 } },
    });
    await expect(
      prepareParty(backend, alice, "alice::x"),
    ).resolves.toMatchObject({ body: { error: { code: -32602 } } });
  });

  it("refuses a topology for another party", async () => {
    const { account: alice } = await account();
    const partyLedger = createPartyLedger();
    partyLedger.generateTopology.mockResolvedValueOnce({
      partyId: `mallory::${alice.partyId.split("::")[1]}`,
      multiHashHex: `1220${"cd".repeat(32)}`,
      topologyTransactions: ["dA=="],
    });
    const { backend } = await createBackend({ partyLedger });
    await expect(prepareParty(backend, alice)).resolves.toMatchObject({
      status: 500,
      body: { error: { code: -32603 } },
    });
  });

  it("refuses a bad signature, another account and a transaction as not submitted, and maps a failed allocation to -32002", async () => {
    const { key, account: alice } = await account();
    const { account: bob } = await account("bob");
    const partyLedger = createPartyLedger();
    const { backend } = await createBackend({ partyLedger });
    const op = (
      (await prepareParty(backend, alice)).body as {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      }
    ).result;
    const good = await signedSubmission(key, op, op.payloadHex);
    await expect(
      backend.handle(
        envelope("allocateParty", alice, {
          ...good,
          signatureBase64: bytesToBase64(new Uint8Array(64)),
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({
      body: { error: { code: -32602, data: { submitted: false } } },
    });
    await expect(
      backend.handle(envelope("allocateParty", bob, good), SESSION),
    ).resolves.toMatchObject({
      body: { error: { code: 4100, data: { submitted: false } } },
    });
    // A prepared transaction cannot allocate a party.
    const tx = (
      (
        await backend.handle(
          envelope("prepare", alice, {
            commandId: "cmd",
            commands: [mintOfferCommand()],
          }),
          SESSION,
        )
      ).body as {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      }
    ).result;
    await expect(
      backend.handle(
        envelope(
          "allocateParty",
          alice,
          await signedSubmission(key, tx, tx.payloadHex),
        ),
        SESSION,
      ),
    ).resolves.toMatchObject({
      body: { error: { code: 4100, data: { submitted: false } } },
    });
    expect(partyLedger.allocate).not.toHaveBeenCalled();

    partyLedger.allocate.mockRejectedValueOnce(new Error("participant down"));
    const failed = await backend.handle(
      envelope("allocateParty", alice, good),
      SESSION,
    );
    expect(failed).toMatchObject({ body: { error: { code: -32002 } } });
    expect(
      (failed.body as { error: { data?: Record<string, unknown> } }).error
        .data?.["submitted"],
    ).toBeUndefined();
  });
});

async function verifyEd25519(
  publicKeyDer: string,
  message: Uint8Array,
  signatureBase64: string,
): Promise<boolean> {
  const key = await crypto.subtle.importKey(
    "raw",
    Uint8Array.from(base64ToBytes(publicKeyDer).slice(-32)),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify(
    { name: "Ed25519" },
    key,
    Uint8Array.from(base64ToBytes(signatureBase64)),
    Uint8Array.from(message),
  );
}

describe("app approval and Privy raw-hash signing", () => {
  /** A user provider over the in-process backend, built from wallet options (appConfirm, signRawHash, ...). */
  async function approvalSetup(
    walletOptions: Record<string, unknown> = {},
    privyOverrides: Record<string, unknown> = {},
  ) {
    const key = await createKey();
    const { backend, ledger } = await createBackend();
    const privy = privyWallet(key, privyOverrides);
    const wallet = {
      ...userWallet(privy),
      ...walletOptions,
    } as Parameters<typeof createCantonPrivyProvider>[0]["wallet"];
    const create = () =>
      createCantonPrivyProvider({
        audience: AUDIENCE,
        wallet,
        partyId: key.partyId,
        networkId: "canton:devnet",
        transport: createCantonPrivyFetchTransport({
          url: "/api/canton",
          fetch: backendFetch(backend),
        }),
      });
    return {
      key,
      ledger,
      signRawHash: privy.signRawHash,
      calls: privy.calls,
      create,
    };
  }

  it("asks the app for every signature, then Privy signs the prepared hash, verified against the party's key", async () => {
    const appConfirm = vi.fn(async () => true);
    const { key, ledger, create, calls } = await approvalSetup({ appConfirm });
    const provider = await create();
    await provider.request(prepareExecute({ commandId: "c-1" }));
    await provider.request(prepareExecute({ commandId: "c-2" }));
    expect(appConfirm).toHaveBeenCalledTimes(2);
    expect(calls.map((call) => call.chainType)).toEqual(["canton", "canton"]);
    expect(calls.map((call) => call.address)).toEqual([
      key.address,
      key.address,
    ]);
    const hashes = ledger.mocks.prepareSubmission.mock.results.map(
      async (result) =>
        `0x${(await (result.value as Promise<{ preparedTransactionHashHex: string }>)).preparedTransactionHashHex}`,
    );
    expect(calls.map((call) => call.hash)).toEqual(await Promise.all(hashes));
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(2);
  });

  it("refuses a signature that does not verify against the party's key, and executes nothing", async () => {
    const other = await createKey("mallory");
    for (const answer of [
      async () => ({
        signature: `0x${Buffer.from(await other.sign(new Uint8Array(32))).toString("hex")}`,
      }),
      async () => ({ signature: `0x${"00".repeat(64)}` }),
    ]) {
      const { ledger, create, signRawHash } = await approvalSetup();
      signRawHash.mockImplementationOnce(answer);
      const provider = await create();
      await expect(
        provider.request(prepareExecute({ commandId: "bad-sig" })),
      ).rejects.toMatchObject({
        code: -32000,
        data: { commandId: "bad-sig", submitted: false },
      });
      expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    }
  });

  it("refuses Privy's answer when it is not a 64-byte 0x hex signature", async () => {
    for (const answer of [
      { signature: "AAAA" },
      { signature: `0x${"ab".repeat(63)}` },
      { signature: new Uint8Array(64) },
      null,
    ]) {
      const { ledger, create, signRawHash } = await approvalSetup();
      signRawHash.mockResolvedValueOnce(answer);
      const provider = await create();
      await expect(
        provider.request(prepareExecute()),
        JSON.stringify(answer),
      ).rejects.toMatchObject({ code: -32000, data: { submitted: false } });
      expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    }
  });

  it("requires appConfirm and Privy's signRawHash: Privy shows no approval UI of its own", async () => {
    await expect(
      (await approvalSetup({ appConfirm: undefined })).create(),
    ).rejects.toThrow(/appConfirm is required/u);
    await expect(
      (await approvalSetup({ appConfirm: "yes" })).create(),
    ).rejects.toThrow(/appConfirm is required/u);
    await expect(
      (await approvalSetup({ signRawHash: undefined })).create(),
    ).rejects.toThrow(/signRawHash/u);
  });

  it("a decline is 4001 and a failing confirmation a failure; neither signs", async () => {
    const declined = await approvalSetup({ appConfirm: async () => false });
    await expect(
      (await declined.create()).request(prepareExecute()),
    ).rejects.toMatchObject({ code: 4001 });
    expect(declined.signRawHash).not.toHaveBeenCalled();
    const failing = await approvalSetup({
      appConfirm: async () => {
        throw new Error("dialog crashed");
      },
    });
    await expect(
      (await failing.create()).request(prepareExecute()),
    ).rejects.toMatchObject({ code: -32000, data: { submitted: false } });
    expect(failing.signRawHash).not.toHaveBeenCalled();
  });

  it("isCantonPrivyProvider knows the SDK's providers only; isCantonEmbeddedWallet reads chain and client", async () => {
    const browserProvider = await (await approvalSetup()).create();
    expect(isCantonPrivyProvider(browserProvider)).toBe(true);
    const key = await createEd25519Key("treasury");
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: true,
    });
    const { backend } = await createTestBackend();
    const managedProvider = await createManagedProvider({
      wallet: managedWallet(authorizationKey, adapter),
      audience: AUDIENCE,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend,
      auth: { type: "managed", publicKeyDer: key.publicKeyDer },
    });
    expect(isCantonPrivyProvider(managedProvider)).toBe(true);
    const lookAlike = {
      request: browserProvider.request,
      on: browserProvider.on,
      removeListener: browserProvider.removeListener,
      emit: browserProvider.emit,
    };
    for (const value of [lookAlike, null, undefined, {}, "provider", 1]) {
      expect(isCantonPrivyProvider(value)).toBe(false);
    }

    expect(
      isCantonEmbeddedWallet({
        address: "a",
        chainType: "canton",
        walletClientType: "privy",
      }),
    ).toBe(true);
    expect(isCantonEmbeddedWallet({ address: "a" })).toBe(true);
    expect(isCantonEmbeddedWallet({ address: "a", chainType: "solana" })).toBe(
      false,
    );
    expect(
      isCantonEmbeddedWallet({
        address: "a",
        walletClientType: "phantom",
      }),
    ).toBe(false);
    expect(isCantonEmbeddedWallet(null)).toBe(false);
    expect(isCantonEmbeddedWallet(undefined)).toBe(false);
  });
});

describe("prepared-operation lifetime (user provider)", () => {
  it("accepts a 24-hour operation when maxPreparedTtlMs is raised to the ceiling", async () => {
    const { provider, ledger, privy } = await setup({
      backendTtlMs: MAX_PREPARED_TTL_MS,
      maxPreparedTtlMs: MAX_PREPARED_TTL_MS,
    });
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-24h" })),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
    expect(privy.calls).toHaveLength(1);
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses a 6-minute operation by default, before Privy signs", async () => {
    const { provider, ledger, privy } = await setup({
      backendTtlMs: 6 * 60_000,
    });
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-6m" })),
    ).rejects.toMatchObject({
      code: -32000,
      // The setting to change, never "a different operation", which reads as tampering.
      message: expect.stringMatching(
        /longer than maxPreparedTtlMs \(300000 ms\)/u,
      ) as unknown,
      data: { commandId: "cmd-6m", submitted: false },
    });
    expect(privy.calls).toHaveLength(0);
    expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  describe("an approval nobody answers", () => {
    beforeEach(() => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    });
    afterEach(() => {
      vi.useRealTimers();
    });
    const EXPIRED = {
      code: -32000,
      category: "expired",
      data: { submitted: false, backendCode: "SIGNING_REQUEST_EXPIRED" },
    };

    it("ends at the operation's expiry, closes the queue's dialog and lets the next request ask", async () => {
      const queue = createCantonPrivyConfirmQueue();
      const { provider, ledger, privy } = await setup({
        confirm: queue.confirm,
      });
      const events: unknown[] = [];
      provider.on("txChanged", (event) => events.push(event));
      const abandoned = provider
        .request(prepareExecute({ commandId: "cmd-a" }))
        .catch((error: unknown) => error);
      const next = provider.request(prepareExecute({ commandId: "cmd-b" }));
      await vi.waitFor(() => expect(queue.getSnapshot()).not.toBeNull());
      const dialog = queue.getSnapshot()!;
      expect(dialog.intent).toMatchObject({ commandId: "cmd-a" });
      await vi.advanceTimersByTimeAsync(4 * 60_000);
      expect(queue.getSnapshot()).toBe(dialog);

      await vi.advanceTimersByTimeAsync(60_000);
      const error = await abandoned;
      expect(error).toMatchObject(EXPIRED);
      expect(isCantonPrivyUserRejection(error)).toBe(false);
      expect(toCantonPrivyError(error)).toMatchObject({
        code: "SIGNING_REQUEST_EXPIRED",
        category: "expired",
        outcome: "not-submitted",
        retryable: false,
      });
      expect(events).toContainEqual(
        expect.objectContaining({ status: "failed", commandId: "cmd-a" }),
      );
      expect(queue.getSnapshot()).not.toBe(dialog);
      // The late click answers nothing, and the next request asks for itself.
      queue.settle(dialog.id, true);
      await vi.waitFor(() =>
        expect(queue.getSnapshot()?.intent).toMatchObject({
          commandId: "cmd-b",
        }),
      );
      expect(privy.signRawHash).not.toHaveBeenCalled();
      queue.settle(queue.getSnapshot()!.id, true);
      await expect(next).resolves.toMatchObject({
        tx: { status: "executed", commandId: "cmd-b" },
      });
      expect(privy.signRawHash).toHaveBeenCalledTimes(1);
      expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
      // Neither approval left its expiry timer behind, nor the queue its pause.
      await vi.advanceTimersByTimeAsync(600);
      expect(vi.getTimerCount()).toBe(0);
    });

    it("ends even when the app's dialog ignores the signal, and a late approval signs nothing", async () => {
      let approve: (approved: boolean) => void = () => undefined;
      let seen: AbortSignal | undefined;
      const { provider, ledger, privy } = await setup({
        confirm: (_intent, { signal }) => {
          seen = signal;
          return new Promise((resolve) => {
            approve = resolve;
          });
        },
      });
      const pending = provider
        .request(prepareExecute())
        .catch((error: unknown) => error);
      await vi.waitFor(() => expect(seen).toBeDefined());
      await vi.advanceTimersByTimeAsync(5 * 60_000);
      expect(await pending).toMatchObject(EXPIRED);
      expect(seen?.aborted).toBe(true);
      approve(true);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(privy.signRawHash).not.toHaveBeenCalled();
      expect(ledger.mocks.executeSubmissionAndWait).not.toHaveBeenCalled();
    });

    it("still reports a disconnect while the dialog is open as 4900", async () => {
      const queue = createCantonPrivyConfirmQueue();
      const { provider } = await setup({ confirm: queue.confirm });
      const pending = provider
        .request(prepareExecute())
        .catch((error: unknown) => error);
      await vi.waitFor(() => expect(queue.getSnapshot()).not.toBeNull());
      await provider.request({ method: "disconnect" });
      expect(await pending).toMatchObject({
        code: 4900,
        data: { submitted: false },
      });
      expect(queue.getSnapshot()).toBeNull();
    });

    it("never ends a message's approval, which has no expiry", async () => {
      const queue = createCantonPrivyConfirmQueue();
      const { key, provider } = await setup({ confirm: queue.confirm });
      const signed = provider.request({
        method: "signMessage",
        params: { message: ownershipMessage(key.partyId) },
      });
      await vi.waitFor(() => expect(queue.getSnapshot()).not.toBeNull());
      await vi.advanceTimersByTimeAsync(25 * 60 * 60_000);
      queue.settle(queue.getSnapshot()!.id, true);
      await expect(signed).resolves.toMatchObject({
        signature: expect.any(String) as unknown,
      });
    });

    it("does not time a server wallet's policy", async () => {
      const seen: AbortSignal[] = [];
      const authorizing = authorizeOperation(
        {
          kind: "server",
          publicKeyDer: "",
          providerType: "remote",
          authorize: async (_intent, { signal }) => {
            seen.push(signal);
            await new Promise((resolve) => setTimeout(resolve, 10_000));
            return "approved";
          },
          sign: async () => new Uint8Array(),
        },
        { kind: "message", partyId: "p", message: "m" },
        {
          expiresAtMs: Date.now() + 1_000,
          now: Date.now,
          signal: new AbortController().signal,
        },
      );
      await vi.advanceTimersByTimeAsync(10_000);
      await expect(authorizing).resolves.toBe("approved");
      expect(seen[0]?.aborted).toBe(false);
    });
  });

  it("refuses maxPreparedTtlMs above 24 hours or zero at construction", async () => {
    for (const maxPreparedTtlMs of [MAX_PREPARED_TTL_MS + 1, 0]) {
      await expect(setup({ maxPreparedTtlMs })).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message:
          "maxPreparedTtlMs must be a whole number of milliseconds from 1 ms to 24 hours.",
      });
    }
  });
});
