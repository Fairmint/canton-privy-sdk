import { describe, expect, it, vi } from "vitest";
import {
  CANTON_PRIVY_SDK_VERSION,
  CantonPrivyCip103Error,
  base64ToBytes,
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  ed25519PublicKeyBase64ToSolanaAddress,
  normalizeEd25519PublicKeyForCanton,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Command,
} from "../src/index.js";
import {
  createCantonPrivyCip103FetchClient,
  createCantonPrivyCip103Provider,
  describeCantonPrivyCip103Request,
  type CantonPrivyApproval,
  type CantonPrivyCip103ApprovalRequest,
  type CantonPrivyCip103Client,
  type PrivySolanaSignMessageInput,
} from "../src/browser.js";
import {
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  allowCantonPrivyCip103Choices,
  cantonPrivyCip103HttpStatus,
  createCantonPrivyCip103Backend,
  createCantonPrivyOperationIssuer,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCip103Ledger,
  type CantonPrivyCip103Read,
} from "../src/server.js";
import { readFileSync } from "node:fs";

const packageJson = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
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
function mintOfferCommand(contractId = "00mint"): CantonPrivyCip103Command {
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
  const publicKeyBase64 = bytesToBase64(raw);
  return {
    pair,
    publicKeyBase64,
    address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
    partyId: `${hint}::${deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64)}`,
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

function createLedger(overrides: Partial<CantonPrivyCip103Ledger> = {}) {
  let hashes = 0;
  const prepareSubmission = vi.fn<CantonPrivyCip103Ledger["prepareSubmission"]>(
    async () => {
      hashes += 1;
      return {
        preparedTransaction: bytesToBase64(new TextEncoder().encode("tx")),
        // A fresh hash per prepare, as Canton's prepared transactions differ.
        preparedTransactionHashHex: hashes.toString(16).padStart(64, "0"),
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      };
    },
  );
  const executeSubmissionAndWait = vi.fn<
    CantonPrivyCip103Ledger["executeSubmissionAndWait"]
  >(async () => ({ updateId: "update-1", completionOffset: 42 }));
  const read = vi.fn<CantonPrivyCip103Ledger["read"]>(async (input) =>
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
    readonly authorizeCommand?: Parameters<
      typeof createCantonPrivyCip103Backend
    >[0]["authorizeCommand"];
    readonly resolveAccount?: (
      auth: string,
      claimed: CantonPrivyCip103Account,
    ) => Promise<CantonPrivyCip103Account | null>;
    readonly now?: () => number;
    readonly replayStore?: Parameters<
      typeof createCantonPrivyOperationIssuer
    >[0]["replayStore"];
  } = {},
) {
  const issuer = await createCantonPrivyOperationIssuer({
    audience: options.audience ?? AUDIENCE,
    secret: SECRET,
    replayStore: options.replayStore ?? createInMemoryCantonPrivyReplayStore(),
    ...(options.now ? { now: options.now } : {}),
  });
  const ledger = options.ledger ?? createLedger();
  const backend = createCantonPrivyCip103Backend<string>({
    issuer,
    ledger,
    resolveAccount:
      options.resolveAccount ??
      (async (auth, claimed) => (auth === SESSION ? claimed : null)),
    authorizeCommand:
      options.authorizeCommand ??
      allowCantonPrivyCip103Choices(CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES),
    synchronizerId: SYNCHRONIZER,
  });
  return { backend, issuer, ledger };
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

function privyWallet(key: Key, name = "Privy") {
  const calls: PrivySolanaSignMessageInput<{
    address: string;
    standardWallet: { name: string };
  }>[] = [];
  const signMessage = vi.fn(
    async (
      input: PrivySolanaSignMessageInput<{
        address: string;
        standardWallet: { name: string };
      }>,
    ) => {
      calls.push(input);
      return { signature: await key.sign(input.message) };
    },
  );
  return {
    wallet: { address: key.address, standardWallet: { name } },
    signMessage,
    calls,
  };
}

const PROMPT_APPROVAL: CantonPrivyApproval<CantonPrivyCip103ApprovalRequest> = {
  mode: "privy-prompt",
  prompt: describeCantonPrivyCip103Request,
};

async function setup(
  options: {
    readonly approval?: CantonPrivyApproval<CantonPrivyCip103ApprovalRequest>;
    readonly hook?: Parameters<typeof backendFetch>[1];
    readonly ledger?: ReturnType<typeof createLedger>;
    readonly client?: (
      inner: CantonPrivyCip103Client,
    ) => CantonPrivyCip103Client;
    readonly signingTimeoutMs?: number;
    readonly backendNow?: () => number;
  } = {},
) {
  const key = await createKey();
  const { backend, ledger } = await createBackend({
    ...(options.ledger ? { ledger: options.ledger } : {}),
    ...(options.backendNow ? { now: options.backendNow } : {}),
  });
  const privy = privyWallet(key);
  const inner = createCantonPrivyCip103FetchClient({
    url: "/api/canton",
    fetch: backendFetch(backend, options.hook),
  });
  const provider = createCantonPrivyCip103Provider({
    audience: AUDIENCE,
    wallet: privy.wallet,
    signMessage: privy.signMessage,
    partyId: key.partyId,
    networkId: "canton:devnet",
    backend: options.client ? options.client(inner) : inner,
    approval: options.approval ?? PROMPT_APPROVAL,
    ...(options.signingTimeoutMs !== undefined
      ? { signingTimeoutMs: options.signingTimeoutMs }
      : {}),
  });
  return { key, backend, ledger, privy, provider };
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

describe("CIP-0103 provider", () => {
  it("reports one local account and its network without calling the backend", async () => {
    const { key, provider, ledger } = await setup();
    const fingerprint = deriveCantonEd25519PublicKeyFingerprint(
      key.publicKeyBase64,
    );
    const account = await provider.request({ method: "getPrimaryAccount" });
    expect(account).toEqual({
      primary: true,
      partyId: key.partyId,
      status: "allocated",
      hint: "alice",
      publicKey: key.publicKeyBase64,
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
      },
      connection: { isConnected: true, isNetworkConnected: true },
      network: { networkId: "canton:devnet" },
    });
    expect(CANTON_PRIVY_SDK_VERSION).toBe(packageJson.version);
    expect(ledger.mocks.read).not.toHaveBeenCalled();
  });

  it("refuses a party, network or approval mode the wallet cannot serve", async () => {
    const key = await createKey();
    const other = await createKey("bob");
    const privy = privyWallet(key);
    const base = {
      audience: AUDIENCE,
      wallet: privy.wallet,
      signMessage: privy.signMessage,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend: { call: vi.fn() } as unknown as CantonPrivyCip103Client,
      approval: PROMPT_APPROVAL,
    };
    expect(() =>
      createCantonPrivyCip103Provider({ ...base, partyId: other.partyId }),
    ).toThrow(/fingerprint/u);
    expect(() =>
      createCantonPrivyCip103Provider({ ...base, networkId: "devnet" }),
    ).toThrow(/networkId/u);
    const external = privyWallet(key, "Phantom");
    expect(() =>
      createCantonPrivyCip103Provider({
        ...base,
        wallet: external.wallet,
        signMessage: external.signMessage,
        approval: { mode: "app-confirm", confirm: async () => true },
      }),
    ).toThrow(/Privy embedded wallet/u);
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
        signedBy: deriveCantonEd25519PublicKeyFingerprint(key.publicKeyBase64),
        party: key.partyId,
      },
    });
    expect(ledger.mocks.prepareSubmission).toHaveBeenCalledWith({
      partyId: key.partyId,
      commandId: "cmd-1",
      command: mintOfferCommand(),
      disclosedContracts: [],
      synchronizerId: SYNCHRONIZER,
    });
    expect(ledger.mocks.executeSubmissionAndWait).toHaveBeenCalledWith(
      expect.objectContaining({
        partyId: key.partyId,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        publicKeyFingerprint: deriveCantonEd25519PublicKeyFingerprint(
          key.publicKeyBase64,
        ),
      }),
    );
    expect(privy.calls[0]?.message).toHaveLength(32);

    // A reused command ID is the safe retry; the ledger deduplicates it.
    await expect(
      provider.request(prepareExecute({ commandId: "cmd-1" })),
    ).resolves.toMatchObject({ tx: { status: "executed" } });
  });

  it("privy-prompt shows Privy's modal; app-confirm asks the app and hides Privy", async () => {
    const prompted = await setup();
    await prompted.provider.request(prepareExecute());
    expect(prompted.privy.calls[0]?.options.uiOptions).toEqual({
      title: "Approve Canton transaction",
      description: expect.stringContaining("MintOffer_Accept") as string,
      buttonText: "Approve",
      isCancellable: true,
      showWalletUIs: true,
    });

    const confirm = vi.fn(async () => true);
    const confirmed = await setup({
      approval: { mode: "app-confirm", confirm },
    });
    await confirmed.provider.request(prepareExecute({ commandId: "c-2" }));
    expect(confirmed.privy.calls[0]?.options.uiOptions).toEqual({
      showWalletUIs: false,
    });
    expect(confirm).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "transaction",
        commandId: "c-2",
        command: mintOfferCommand(),
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) as unknown }),
    );
  });

  it("app-confirm decline: 4001, nothing prepared or signed", async () => {
    const declined = await setup({
      approval: { mode: "app-confirm", confirm: async () => false },
    });
    const events: unknown[] = [];
    declined.provider.on("txChanged", (event) => events.push(event));
    await expect(
      declined.provider.request(prepareExecute({ commandId: "cmd-d" })),
    ).rejects.toMatchObject({
      code: 4001,
      data: { commandId: "cmd-d", submitted: false },
    });
    expect(declined.ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
    expect(declined.privy.signMessage).not.toHaveBeenCalled();
    expect(events).toEqual([
      { status: "pending", commandId: "cmd-d" },
      { status: "failed", commandId: "cmd-d" },
    ]);
  });

  it("Privy rejection: 4001, prepared but not executed", async () => {
    const rejected = await setup();
    const events: unknown[] = [];
    rejected.provider.on("txChanged", (event) => events.push(event));
    rejected.privy.signMessage.mockRejectedValueOnce(
      new Error("User rejected the request"),
    );
    await expect(
      rejected.provider.request(prepareExecute({ commandId: "cmd-r" })),
    ).rejects.toMatchObject({ code: 4001 });
    expect(rejected.ledger.mocks.prepareSubmission).toHaveBeenCalledTimes(1);
    expect(
      rejected.ledger.mocks.executeSubmissionAndWait,
    ).not.toHaveBeenCalled();
    expect(events).toEqual([
      { status: "pending", commandId: "cmd-r" },
      { status: "failed", commandId: "cmd-r" },
    ]);
  });

  it("reports a confirm that throws as a failure, not as the user declining", async () => {
    const { provider, ledger, privy } = await setup({
      approval: {
        mode: "app-confirm",
        confirm: async () => {
          throw new Error("modal failed to render");
        },
      },
    });
    await expect(provider.request(prepareExecute())).rejects.toMatchObject({
      code: -32000,
      data: { submitted: false },
    });
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
    expect(privy.signMessage).not.toHaveBeenCalled();
    await expect(
      provider.request({
        method: "signMessage",
        params: { message: "x".repeat(80) },
      }),
    ).rejects.toMatchObject({ code: -32603 });
    expect(privy.signMessage).not.toHaveBeenCalled();
  });

  it("validates params: one command, its own party, one request at a time", async () => {
    const other = await createKey("bob");
    let release: (value: boolean) => void = () => undefined;
    const { provider } = await setup({
      approval: {
        mode: "app-confirm",
        confirm: () =>
          new Promise<boolean>((resolve) => {
            release = resolve;
          }),
      },
    });
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand(), mintOfferCommand("00b")] },
      }),
    ).rejects.toMatchObject({ code: -32602 });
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
      provider.request({ method: "prepareExecute", params: {} }),
    ).rejects.toMatchObject({ code: 4200 });

    const first = provider.request(prepareExecute());
    await Promise.resolve();
    // Busy: refused before anything happened, so a not-submitted code.
    await expect(provider.request(prepareExecute())).rejects.toMatchObject({
      code: -32000,
      data: { submitted: false },
    });
    await expect(
      provider.request({
        method: "signMessage",
        params: { message: "x".repeat(80) },
      }),
    ).rejects.toMatchObject({ code: -32000 });
    release(true);
    await expect(first).resolves.toMatchObject({ tx: { status: "executed" } });
  });

  it("signs nothing when the backend returns a different operation", async () => {
    const other = await createKey("bob");
    const changes: Record<string, unknown>[] = [
      { partyId: other.partyId },
      { publicKeyBase64: other.publicKeyBase64 },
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
      expect(privy.signMessage).not.toHaveBeenCalled();
    }
  });

  it("reports any failure before submission with a not-submitted code", async () => {
    const { provider, privy } = await setup({ signingTimeoutMs: 20 });
    privy.signMessage.mockImplementationOnce(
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
        (error: unknown) => error as CantonPrivyCip103Error,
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

  it("prepares the command as parsed, whatever the caller changes during approval", async () => {
    const command = mintOfferCommand();
    const body = command.ExerciseCommand as Record<string, unknown>;
    const preference = ["pkg-a"];
    const { provider, ledger } = await setup({
      approval: {
        mode: "app-confirm",
        confirm: async (request) => {
          body["choice"] = "Transfer";
          (body["choiceArgument"] as Record<string, unknown>)["amount"] = "1e9";
          preference[0] = "pkg-b";
          expect(Object.isFrozen(request)).toBe(true);
          if (request.kind === "transaction") {
            expect(Object.isFrozen(request.command.ExerciseCommand)).toBe(true);
          }
          return true;
        },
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
        command: mintOfferCommand(),
        packageIdSelectionPreference: ["pkg-a"],
      }),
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
    const { provider, ledger } = await setup();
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
      `{"ExerciseCommand":{"templateId":"${MINT_OFFER}","contractId":"00mint","choice":"MintOffer_Accept","choiceArgument":{"__proto__":{"receiver":"Alice"},"extraArgs":{"context":{"values":{}},"meta":{"values":{}}}}}}`,
    ) as CantonPrivyCip103Command;
    let seen: Record<string, unknown> | undefined;
    const { provider, ledger } = await setup({
      approval: {
        mode: "app-confirm",
        confirm: async (request) => {
          if (request.kind === "transaction") {
            seen = (request.command.ExerciseCommand as Record<string, unknown>)[
              "choiceArgument"
            ] as Record<string, unknown>;
          }
          return true;
        },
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
    const sent = ledger.mocks.prepareSubmission.mock.calls[0]?.[0] as {
      command: unknown;
    };
    expect(JSON.stringify(sent.command)).toBe(JSON.stringify(raw));
  });

  it("swallows a confirmation that rejects after disconnect won the race", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      const { provider } = await setup({
        approval: {
          mode: "app-confirm",
          confirm: (_request, { signal }) =>
            new Promise<boolean>((_resolve, reject) => {
              signal.addEventListener("abort", () => {
                setTimeout(() => reject(new Error("modal torn down")), 0);
              });
            }),
        },
      });
      const pending = provider.request(prepareExecute());
      await Promise.resolve();
      await provider.request({ method: "disconnect" });
      await expect(pending).rejects.toMatchObject({ code: 4900 });
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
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
    expect(events.at(-1)).toEqual({ status: "failed", commandId: "cmd-r" });
  });

  it("aborts a pending approval on disconnect and answers 4900 afterwards", async () => {
    let confirmSignal: AbortSignal | undefined;
    const { provider, ledger } = await setup({
      approval: {
        mode: "app-confirm",
        confirm: (_request, { signal }) => {
          confirmSignal = signal;
          return new Promise<boolean>(() => undefined);
        },
      },
    });
    const accounts: unknown[] = [];
    provider.on("accountsChanged", (value) => accounts.push(value));
    const pending = provider.request(prepareExecute());
    await Promise.resolve();
    await expect(provider.request({ method: "disconnect" })).resolves.toBe(
      null,
    );
    await expect(pending).rejects.toMatchObject({ code: 4900 });
    expect(confirmSignal?.aborted).toBe(true);
    expect(accounts).toEqual([[]]);
    expect(ledger.mocks.prepareSubmission).not.toHaveBeenCalled();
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
    expect(privy.calls[0]?.options.uiOptions).toMatchObject({
      title: "Sign a message",
      showWalletUIs: true,
    });

    for (const refused of [
      "",
      "a".repeat(32),
      `\u0012 ${"a".repeat(32)}`,
      `${"a".repeat(70)}\u0000`,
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

  it("asks the app, then signs without Privy's UI, for a message in app-confirm mode", async () => {
    const confirm = vi.fn(async () => true);
    const { key, provider, privy } = await setup({
      approval: { mode: "app-confirm", confirm },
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
    expect(privy.calls[0]?.options.uiOptions).toEqual({
      showWalletUIs: false,
    });
    expect(events).toEqual(["pending", "signed"]);

    confirm.mockResolvedValueOnce(false);
    await expect(
      provider.request({ method: "signMessage", params: { message } }),
    ).rejects.toMatchObject({ code: 4001 });
    expect(privy.signMessage).toHaveBeenCalledTimes(1);
    expect(events.slice(2)).toEqual(["pending", "failed"]);
  });

  it("answers 4001 when the user rejects a message in Privy", async () => {
    const { key, provider, privy } = await setup();
    const events: unknown[] = [];
    provider.on("messageSignature", (event) =>
      events.push((event as { status: string }).status),
    );
    privy.signMessage.mockRejectedValueOnce(
      new Error("User rejected the request"),
    );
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

    await expect(
      provider.request({
        method: "ledgerApi",
        params: {
          requestMethod: "get",
          resource: "/v2/state/ledger-end",
          query: { a: 1 },
        },
      }),
    ).rejects.toMatchObject({ code: 4200 });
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
    ).rejects.toBeInstanceOf(CantonPrivyCip103Error);
  });
});

describe("CIP-0103 backend", () => {
  async function account(hint = "alice") {
    const key = await createKey(hint);
    return {
      key,
      account: { partyId: key.partyId, publicKeyBase64: key.publicKeyBase64 },
    };
  }

  function envelope(
    op: string,
    claimed: CantonPrivyCip103Account,
    params: unknown,
  ) {
    return {
      protocol: "canton-privy-cip103",
      version: 1,
      op,
      account: claimed,
      params,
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
            publicKeyBase64: alice.publicKeyBase64,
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
      backend.handle({ ...read, op: "allocateParty" }, SESSION),
    ).resolves.toMatchObject({
      status: 404,
      body: { error: { code: -32601 } },
    });
  });

  it("prepares as the caller's party under the command policy", async () => {
    const { account: alice } = await account();
    const ledger = createLedger();
    const { backend } = await createBackend({ ledger });
    const response = await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd-1",
        command: mintOfferCommand(),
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
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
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
          command: mintOfferCommand(),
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
          command: { ...mintOfferCommand(), CreateCommand: {} },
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
          command: mintOfferCommand(),
          ...params,
        }),
        SESSION,
      );
    const disclosed = (synchronizerId: string) => ({
      contractId: "00c",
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
    const allow = allowCantonPrivyCip103Choices(
      CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
    );
    expect(allow({ command: mintOfferCommand() })).toBe(true);
    expect(
      allow({
        command: {
          ExerciseCommand: {
            templateId: TRANSFER_FACTORY,
            contractId: "00f",
            choice: "TransferFactory_Transfer",
            choiceArgument: {},
          },
        },
      }),
    ).toBe(true);
    expect(
      allow({
        command: {
          ExerciseCommand: {
            templateId: `abc123${MINT_OFFER.slice(MINT_OFFER.indexOf(":"))}`,
            contractId: "00m",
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
            contractId: "00m",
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
      allowCantonPrivyCip103Choices([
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
    const { backend, issuer } = await createBackend({ ledger });
    const prepared = (await backend.handle(
      envelope("prepare", alice, {
        commandId: "cmd",
        command: mintOfferCommand(),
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
      publicKeyBase64: alice.publicKeyBase64,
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
      publicKeyBase64: alice.publicKeyBase64,
      synchronizerId: SYNCHRONIZER,
      payloadHex: "cd".repeat(32),
    });
    await expect(
      backend.handle(
        envelope("execute", alice, {
          operationId: foreign.operationId,
          requestId: foreign.requestId,
          bindingToken: foreign.bindingToken,
          publicKeyBase64: alice.publicKeyBase64,
          signatureBase64: bytesToBase64(
            await key.sign(
              Uint8Array.from(Buffer.from("cd".repeat(32), "hex")),
            ),
          ),
        }),
        SESSION,
      ),
    ).resolves.toMatchObject({ status: 401, body: { error: { code: 4100 } } });
    expect(issuer.audience).toBe(AUDIENCE);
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
        command: mintOfferCommand(),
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
          publicKeyBase64: alice.publicKeyBase64,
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

  async function prepareOp(
    backend: Backend,
    claimed: CantonPrivyCip103Account,
  ) {
    const response = (await backend.handle(
      envelope("prepare", claimed, {
        commandId: "cmd",
        command: mintOfferCommand(),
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

  async function signedSubmission(
    key: Key,
    op: Awaited<ReturnType<typeof prepareOp>>,
    payloadHex = op.payloadHex,
  ) {
    return {
      operationId: op.operationId,
      requestId: op.requestId,
      bindingToken: op.bindingToken,
      publicKeyBase64: key.publicKeyBase64,
      signatureBase64: bytesToBase64(
        await key.sign(Uint8Array.from(Buffer.from(payloadHex, "hex"))),
      ),
    };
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

  it("refuses tampered, mis-signed and expired submissions without using them up", async () => {
    const { key, account: alice } = await account();
    const other = await createKey("alice");
    let clock = Date.parse("2026-11-16T12:00:00.000Z");
    const ledger = createLedger();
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

  it("answers 4200 for a read the participant does not serve, so node-sdk falls back", async () => {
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
      CantonPrivyCip103Read,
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
            ...acsBody(alice.partyId).eventFormat,
            filtersForAnyParty: {},
          },
        },
        4100,
      ],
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
      [{ ...acsBody(alice.partyId), filtersForAnyParty: {} }, 4100],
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
      CantonPrivyCip103Read,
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
            command: mintOfferCommand(),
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
        cantonPrivyCip103HttpStatus,
      ),
    ).toEqual([400, 400, 400, 400, 404, 401, 429, 500, 500]);
  });

  it("normalizes the account key before comparing it", async () => {
    const { account: alice } = await account();
    const resolveAccount = vi.fn(
      async (_auth: string, claimed: CantonPrivyCip103Account) => ({
        partyId: claimed.partyId,
        publicKeyBase64: alice.publicKeyBase64,
      }),
    );
    const { backend } = await createBackend({ resolveAccount });
    await expect(
      backend.handle(
        envelope(
          "ledgerApi",
          {
            partyId: alice.partyId,
            publicKeyBase64: normalizeEd25519PublicKeyForCanton(
              alice.publicKeyBase64,
            ),
          },
          { requestMethod: "get", resource: "/v2/state/ledger-end" },
        ),
        SESSION,
      ),
    ).resolves.toMatchObject({ status: 200 });
  });
});
