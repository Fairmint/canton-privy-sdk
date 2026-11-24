/** The backend recomputes the prepared-transaction hash and never signs the participant's word for it. */
import { TxHashingError } from "@canton-network/core-tx-hashing";
import { describe, expect, it, vi } from "vitest";

import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH,
  bytesToBase64,
  type CantonPrivyCip103Command,
} from "../src/index.js";
import {
  createCantonPrivyCip103Provider,
  createCantonPrivyFetchClient,
} from "../src/browser.js";
import {
  createCantonPrivyCip103Provider as createManagedProvider,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCip103ErrorEvent,
  type CantonPrivyCip103Ledger,
} from "../src/server.js";
import { createCantonPrivyOperationIssuer } from "../src/internal/issuer.js";
import {
  checkPreparedTransactionHash,
  isSameSynchronizer,
} from "../src/server/prepared-hash.js";
import { CAPTURED_PREPARED_TRANSACTIONS } from "./fixtures/prepared-transactions.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  allowAllPolicy,
  buildPreparedTransaction,
  createAuthorizationKey,
  createEd25519Key,
  createManagedAdapter,
  createTestBackend,
  createTestLedger,
  fromHex,
  managedWallet,
  privyCantonWallet,
  signRawHashWith,
  type TestKey,
} from "./support.js";

type PrepareInput = Parameters<CantonPrivyCip103Ledger["prepareSubmission"]>[0];

/** The party and (logical) synchronizer the captured vectors were prepared for. */
const VECTORS_PARTY =
  "hash-vectors-owner::1220ed3b217454bb6df71539d8119d679210ef528ca8d36711779eb09d5d7337b095";
const VECTORS_SYNCHRONIZER =
  "wallet::1220e7b23ea52eb5c672fb0b1cdbc916922ffed3dd7676c223a605664315e2d43edd";

type Prepared = Awaited<
  ReturnType<CantonPrivyCip103Ledger["prepareSubmission"]>
>;

const MINT_OFFER_ACCEPT: CantonPrivyCip103Command = {
  ExerciseCommand: {
    templateId:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
    contractId: "00d1",
    choice: "MintOffer_Accept",
    choiceArgument: {
      extraArgs: { context: { values: {} }, meta: { values: {} } },
    },
  },
};

function prepareExecute(commandId: string) {
  return {
    method: "prepareExecuteAndWait",
    params: { commands: [MINT_OFFER_ACCEPT], commandId },
  };
}

function envelope(op: string, key: TestKey, params: unknown) {
  return {
    protocol: CANTON_PRIVY_CIP103_PROTOCOL,
    version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
    op,
    account: { partyId: key.partyId, publicKeyBase64: key.publicKeyBase64 },
    params,
  };
}

/** The last hex digit flipped: a hash one bit away from the right one. */
function flipLast(hex: string): string {
  const last = hex.at(-1) === "0" ? "1" : "0";
  return `${hex.slice(0, -1)}${last}`;
}

/** A user-signed provider over a backend whose participant answers `answer` to every prepare. */
async function userSigned(
  answer: (
    input: Parameters<CantonPrivyCip103Ledger["prepareSubmission"]>[0],
  ) => Prepared | Promise<Prepared>,
) {
  const key = await createEd25519Key();
  const ledger = createTestLedger();
  ledger.prepareSubmission.mockImplementation(async (input) => answer(input));
  const errors: CantonPrivyCip103ErrorEvent[] = [];
  const { backend } = await createTestBackend({
    ledger,
    onError: (event) => errors.push(event),
  });
  const appConfirm = vi.fn(async () => true);
  const signRawHash = signRawHashWith(key);
  const provider = await createCantonPrivyCip103Provider({
    audience: AUDIENCE,
    wallet: {
      kind: "user-signed",
      privyWallet: privyCantonWallet(key),
      signRawHash,
      appConfirm,
    },
    partyId: key.partyId,
    networkId: "canton:devnet",
    backend: createCantonPrivyFetchClient({
      url: "/api/canton",
      fetch: async (_url, init) => {
        const response = await backend.handle(
          JSON.parse(String(init?.body)) as Record<string, unknown>,
          { type: "session" },
        );
        return new Response(JSON.stringify(response.body), {
          status: response.status,
        });
      },
    }),
  });
  return { key, ledger, backend, errors, appConfirm, signRawHash, provider };
}

async function expectRefusedBeforeSigning(
  setup: Awaited<ReturnType<typeof userSigned>>,
) {
  await expect(
    setup.provider.request(prepareExecute("cmd-1")),
  ).rejects.toMatchObject({
    // The provider's not-submitted -32000, carrying the backend's -32603.
    code: -32000,
    data: { commandId: "cmd-1", submitted: false, backendCode: -32603 },
  });
  expect(setup.appConfirm).not.toHaveBeenCalled();
  expect(setup.signRawHash).not.toHaveBeenCalled();
  expect(setup.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  expect(setup.errors).toHaveLength(1);
  expect(setup.errors[0]).toMatchObject({ op: "prepare", code: -32603 });
  return setup.errors[0]?.cause;
}

describe("prepared hash recomputation", () => {
  // The captured transactions act as the vectors' own party (whose key the tests do not hold), so they are checked
  // here directly, and end to end below as another party's transaction; the end-to-end signing and execute of a real
  // hash run on transactions built with the same library (`buildPreparedTransaction`).
  it.each(CAPTURED_PREPARED_TRANSACTIONS)(
    "recomputes a real participant's $scheme hash and reads the transaction's metadata",
    async (fixture) => {
      const checked = await checkPreparedTransactionHash(
        fixture.preparedTransaction,
        fixture.scheme,
        fixture.expected.hash,
      );
      expect(checked).toEqual({
        ok: true,
        hashHex: fixture.expected.hash,
        metadata: {
          actAs: [VECTORS_PARTY],
          commandId: expect.any(String),
          synchronizerId: `${VECTORS_SYNCHRONIZER}::35-0`,
        },
      });
      if (checked.ok) {
        expect(
          isSameSynchronizer(
            VECTORS_SYNCHRONIZER,
            checked.metadata.synchronizerId,
          ),
        ).toBe(true);
      }
    },
  );

  it.each(CAPTURED_PREPARED_TRANSACTIONS)(
    "refuses a real participant's $scheme transaction prepared for another party, after its hash matched",
    async (fixture) => {
      const setup = await userSigned(() => ({
        preparedTransaction: fixture.preparedTransaction,
        preparedTransactionHashHex: fixture.expected.hash,
        hashingSchemeVersion: fixture.scheme,
      }));
      const cause = await expectRefusedBeforeSigning(setup);
      expect((cause as Error).message).toBe(
        "The prepared transaction's actAs differs from the request's.",
      );
    },
  );

  it("signs and executes a transaction whose recomputed hash and metadata match, on the physical synchronizer", async () => {
    for (const scheme of [
      "HASHING_SCHEME_VERSION_V2",
      "HASHING_SCHEME_VERSION_V3",
    ] as const) {
      let built: Prepared | undefined;
      const setup = await userSigned(async (input) => {
        built = await buildPreparedTransaction({
          partyId: input.partyId,
          commandId: input.commandId,
          // The participant names the physical synchronizer.
          synchronizerId: `${input.synchronizerId}::35-0`,
          scheme,
        });
        return built;
      });
      await expect(
        setup.provider.request(prepareExecute("cmd-1")),
      ).resolves.toMatchObject({ tx: { status: "executed" } });
      expect(setup.signRawHash).toHaveBeenCalledWith(
        expect.objectContaining({
          hash: `0x${built!.preparedTransactionHashHex}`,
        }),
      );
      expect(setup.ledger.executeSubmissionAndWait).toHaveBeenCalledWith(
        expect.objectContaining({
          preparedTransaction: built!.preparedTransaction,
          hashingSchemeVersion: scheme,
        }),
      );
      expect(setup.errors).toEqual([]);
    }
  });

  // A hostile participant (or a buggy port) answers with another transaction, hashed correctly: the hash check passes,
  // the metadata check refuses it before the app, Privy or the ledger's execute is reached.
  for (const [name, field, change] of [
    [
      "acting as another party",
      "actAs",
      (input: PrepareInput) => ({
        actAs: [`attacker::1220${"ef".repeat(32)}`],
      }),
    ],
    [
      "acting as the party and another",
      "actAs",
      (input: PrepareInput) => ({
        actAs: [input.partyId, `attacker::1220${"ef".repeat(32)}`],
      }),
    ],
    ["acting as no one", "actAs", () => ({ actAs: [] })],
    [
      "under another command ID",
      "commandId",
      () => ({ commandId: "cmd-other" }),
    ],
    [
      "on another synchronizer",
      "synchronizerId",
      () => ({ synchronizerId: "other-domain::1220abcd" }),
    ],
    [
      "on a synchronizer whose id only starts with the requested one",
      "synchronizerId",
      (input: PrepareInput) => ({
        synchronizerId: `${input.synchronizerId}::evil`,
      }),
    ],
  ] as const) {
    it(`refuses a correctly hashed transaction ${name}`, async () => {
      const setup = await userSigned((input) =>
        buildPreparedTransaction({
          partyId: input.partyId,
          commandId: input.commandId,
          synchronizerId: input.synchronizerId,
          ...change(input),
        }),
      );
      const cause = await expectRefusedBeforeSigning(setup);
      expect((cause as Error).message).toBe(
        `The prepared transaction's ${field} differs from the request's.`,
      );
    });
  }

  it("names the same synchronizer only for the id itself or its physical form", () => {
    expect(isSameSynchronizer("a::1220", "a::1220")).toBe(true);
    expect(isSameSynchronizer("a::1220", "a::1220::35-0")).toBe(true);
    for (const other of [
      "a::12201",
      "a::1220::35",
      "a::1220::35-0::1-1",
      "a::1220::x-0",
      "b::1220::35-0",
      "",
    ]) {
      expect(isSameSynchronizer("a::1220", other)).toBe(false);
    }
  });

  it.each(CAPTURED_PREPARED_TRANSACTIONS)(
    "refuses a real $scheme prepared transaction with a hash one digit off, before the app or Privy is asked",
    async (fixture) => {
      const setup = await userSigned(() => ({
        preparedTransaction: fixture.preparedTransaction,
        preparedTransactionHashHex: flipLast(fixture.expected.hash),
        hashingSchemeVersion: fixture.scheme,
      }));
      const cause = await expectRefusedBeforeSigning(setup);
      expect(cause).toBeInstanceOf(Error);
      expect((cause as Error).message).toMatch(
        /does not match the recomputed/u,
      );
      expect((cause as Error).message).toContain(fixture.expected.hash);
    },
  );

  it("refuses the right hash under the wrong scheme label", async () => {
    const [v2] = CAPTURED_PREPARED_TRANSACTIONS.filter(
      (fixture) => fixture.scheme === "HASHING_SCHEME_VERSION_V2",
    );
    if (v2 === undefined) throw new Error("no V2 fixture");
    const setup = await userSigned(() => ({
      preparedTransaction: v2.preparedTransaction,
      preparedTransactionHashHex: v2.expected.hash,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    }));
    const cause = await expectRefusedBeforeSigning(setup);
    expect((cause as Error).message).toMatch(/does not match the recomputed/u);
  });

  it("refuses a participant's hash of another transaction (a substituted transaction)", async () => {
    const key = await createEd25519Key();
    const shown = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "shown",
    });
    const executed = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "executed",
    });
    expect(executed.preparedTransactionHashHex).not.toBe(
      shown.preparedTransactionHashHex,
    );
    const setup = await userSigned(() => ({
      ...executed,
      preparedTransactionHashHex: shown.preparedTransactionHashHex,
    }));
    await expectRefusedBeforeSigning(setup);
  });

  it("refuses a transaction it cannot decode, with the hashing library's refusal as the cause", async () => {
    const setup = await userSigned(() => ({
      preparedTransaction: "dHg=",
      preparedTransactionHashHex: "ab".repeat(32),
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    }));
    const cause = await expectRefusedBeforeSigning(setup);
    expect(cause).toBeInstanceOf(TxHashingError);
    expect((cause as TxHashingError).code).toBe("DECODE_FAILED");
  });

  it("refuses a hash that is not 32 bytes of hex as an invalid prepared transaction", async () => {
    const key = await createEd25519Key();
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
    });
    for (const hash of [
      built.preparedTransactionHashHex.slice(2),
      `${built.preparedTransactionHashHex}00`,
      `0x${built.preparedTransactionHashHex.slice(2)}`,
    ]) {
      const setup = await userSigned(() => ({
        ...built,
        preparedTransactionHashHex: hash,
      }));
      await expect(
        setup.provider.request(prepareExecute("cmd-1")),
      ).rejects.toMatchObject({
        code: -32000,
        data: { submitted: false, backendCode: -32603 },
      });
      expect(setup.signRawHash).not.toHaveBeenCalled();
      expect(setup.errors[0]?.message).toBe(
        "The ledger returned an invalid prepared transaction.",
      );
    }
  });

  it("accepts the participant's hash in upper case and issues its own", async () => {
    const key = await createEd25519Key();
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
    });
    const { backend, ledger } = await createTestBackend();
    ledger.prepareSubmission.mockImplementation(async () => ({
      ...built,
      preparedTransactionHashHex:
        built.preparedTransactionHashHex.toUpperCase(),
    }));
    const prepared = await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-1",
        command: MINT_OFFER_ACCEPT,
      }),
      { type: "session" },
    );
    expect(prepared).toMatchObject({
      status: 200,
      body: { result: { payloadHex: built.preparedTransactionHashHex } },
    });
  });

  it("refuses a transaction longer than a binding token without hashing it", async () => {
    const oversized = "A".repeat(CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH + 4);
    await expect(
      checkPreparedTransactionHash(
        oversized,
        "HASHING_SCHEME_VERSION_V2",
        "ab".repeat(32),
      ),
    ).resolves.toMatchObject({ ok: false, reason: "too-large" });
    const setup = await userSigned(() => ({
      preparedTransaction: oversized,
      preparedTransactionHashHex: "ab".repeat(32),
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    }));
    const cause = await expectRefusedBeforeSigning(setup);
    expect((cause as Error).message).toMatch(/longer than/u);
  });

  it("refuses a mismatch before the managed wallet's policy or Privy raw signing runs", async () => {
    const key = await createEd25519Key("treasury");
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: true,
    });
    const policy = allowAllPolicy();
    const shown = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "shown",
    });
    const executed = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "executed",
    });
    const ledger = createTestLedger();
    ledger.prepareSubmission.mockImplementation(async () => ({
      ...executed,
      preparedTransactionHashHex: shown.preparedTransactionHashHex,
    }));
    const { backend } = await createTestBackend({ ledger });
    const provider = await createManagedProvider({
      wallet: managedWallet(authorizationKey, adapter, { policy }),
      audience: AUDIENCE,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend,
      auth: { type: "managed", publicKeyBase64: key.publicKeyBase64 },
    });
    await expect(
      provider.request(prepareExecute("cmd-1")),
    ).rejects.toMatchObject({
      // The provider's not-submitted -32000, carrying the backend's -32603.
      code: -32000,
      data: { commandId: "cmd-1", submitted: false, backendCode: -32603 },
    });
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(adapter.rawSign).not.toHaveBeenCalled();
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses to execute an operation whose binding token carries another transaction than the hash signed", async () => {
    const key = await createEd25519Key();
    const signed = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "signed",
    });
    const other = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "other",
    });
    const errors: CantonPrivyCip103ErrorEvent[] = [];
    const { backend, ledger } = await createTestBackend({
      onError: (event) => errors.push(event),
    });
    // A token minted with the backend's own secret (a leaked secret, or a bug): hash A, transaction B.
    const forger = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    const forged = await forger.issue({
      requestId: "cmd-1",
      purpose: "interactive-submission",
      partyId: key.partyId,
      publicKeyBase64: key.publicKeyBase64,
      synchronizerId: SYNCHRONIZER,
      payloadHex: signed.preparedTransactionHashHex,
      context: {
        commandId: "cmd-1",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      },
      state: {
        preparedTransaction: other.preparedTransaction,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        commandId: "cmd-1",
      },
    });
    const response = await backend.handle(
      envelope("execute", key, {
        operationId: forged.operationId,
        requestId: forged.requestId,
        bindingToken: forged.bindingToken,
        publicKeyBase64: key.publicKeyBase64,
        signatureBase64: bytesToBase64(
          await key.sign(fromHex(signed.preparedTransactionHashHex)),
        ),
      }),
      { type: "session" },
    );
    expect(response).toMatchObject({
      status: 500,
      body: {
        error: {
          code: -32603,
          message: "The prepared operation does not match its transaction.",
          data: { commandId: "cmd-1", submitted: false },
        },
      },
    });
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect((errors[0]?.cause as Error).message).toMatch(
      /does not match the recomputed/u,
    );
  });
});
