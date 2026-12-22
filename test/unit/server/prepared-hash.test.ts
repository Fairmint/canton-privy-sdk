/** The backend recomputes the prepared-transaction hash and never signs the participant's word for it. */
import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { TxHashingError } from "@canton-network/core-tx-hashing";
import {
  isCantonProtocolError,
  type PreparedTransactionMetadata,
} from "@fairmint/canton-protocol/transaction";
import { describe, expect, it, vi } from "vitest";

import {
  PROTOCOL_VERSION,
  type CantonPrivyPreparedOperation,
  type Cip103Command,
} from "../../../src/index.js";
import {
  createCantonPrivyProvider,
  createCantonPrivyFetchTransport,
} from "../../../src/browser.js";
import {
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyServerErrorEvent,
  type CantonLedgerPort,
} from "../../../src/server.js";
import { createCantonPrivyProvider as createManagedProvider } from "../../../src/server/managed/provider.js";
import { createCantonPrivyOperationIssuer } from "../../../src/internal/issuer.js";
import {
  checkPreparedTransaction,
  checkPreparedTransactionTimes,
  microsOf,
} from "../../../src/server/prepared-hash.js";
import { CAPTURED_PREPARED_TRANSACTIONS } from "../../vectors/prepared-transactions.js";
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
  type TestHashingScheme,
  type TestKey,
} from "../../support/index.js";
import { RPC_PROTOCOL } from "../../../src/core/wire.js";
import { MAX_BINDING_TOKEN_LENGTH } from "../../../src/internal/schemas.js";
import { bytesToBase64 } from "../../../src/core/encoding.js";
import { CLOCK_SKEW_MS } from "../../../src/server/backend/options.js";

type PrepareInput = Parameters<CantonLedgerPort["prepareSubmission"]>[0];

/** The party and (logical) synchronizer the captured vectors were prepared for. */
const VECTORS_PARTY =
  "hash-vectors-owner::1220ed3b217454bb6df71539d8119d679210ef528ca8d36711779eb09d5d7337b095";
const VECTORS_SYNCHRONIZER =
  "wallet::1220e7b23ea52eb5c672fb0b1cdbc916922ffed3dd7676c223a605664315e2d43edd";

type Prepared = Awaited<ReturnType<CantonLedgerPort["prepareSubmission"]>>;

const MINT_OFFER_ACCEPT: Cip103Command = {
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

function prepareExecute(commandId: string) {
  return {
    method: "prepareExecuteAndWait",
    params: { commands: [MINT_OFFER_ACCEPT], commandId },
  };
}

function envelope(op: string, key: TestKey, params: unknown) {
  return {
    protocol: RPC_PROTOCOL,
    version: PROTOCOL_VERSION,
    op,
    account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
    params,
  };
}

/** The command ID a captured transaction names, read with the proto schema alone (not through the code under test). */
function capturedCommandId(preparedTransaction: string): string {
  const commandId = PreparedTransaction.fromBinary(
    Uint8Array.from(atob(preparedTransaction), (char) => char.charCodeAt(0)),
  ).metadata?.submitterInfo?.commandId;
  if (commandId === undefined || commandId === "") {
    throw new Error("The captured transaction names no command ID.");
  }
  return commandId;
}

/** A refusal's cause is canton-protocol's error with this code and field (never a value). */
function expectProtocolCause(cause: unknown, code: string, field?: string) {
  expect(isCantonProtocolError(cause)).toBe(true);
  expect(cause).toMatchObject({
    code,
    ...(field !== undefined ? { field } : {}),
  });
}

/** The last hex digit flipped: a hash one bit away from the right one. */
function flipLast(hex: string): string {
  const last = hex.at(-1) === "0" ? "1" : "0";
  return `${hex.slice(0, -1)}${last}`;
}

/**
 * A user provider over a backend (preparing under `hashingSchemeVersion`, V2 by default) whose participant
 * answers `answer` to every prepare.
 */
async function userSigned(
  answer: (
    input: Parameters<CantonLedgerPort["prepareSubmission"]>[0],
  ) => Prepared | Promise<Prepared>,
  hashingSchemeVersion: TestHashingScheme = "HASHING_SCHEME_VERSION_V2",
) {
  const key = await createEd25519Key();
  const ledger = createTestLedger();
  ledger.prepareSubmission.mockImplementation(async (input) => answer(input));
  const errors: CantonPrivyServerErrorEvent[] = [];
  const { backend } = await createTestBackend({
    ledger,
    hashingSchemeVersion,
    onError: (event) => errors.push(event),
  });
  const appConfirm = vi.fn(async () => true);
  const signRawHash = signRawHashWith(key);
  const provider = await createCantonPrivyProvider({
    audience: AUDIENCE,
    wallet: {
      kind: "user",
      privyWallet: privyCantonWallet(key),
      signRawHash,
      appConfirm,
    },
    partyId: key.partyId,
    networkId: "canton:devnet",
    transport: createCantonPrivyFetchTransport({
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
      const commandId = capturedCommandId(fixture.preparedTransaction);
      // Requested on the logical synchronizer; the participant named its physical form.
      const checked = await checkPreparedTransaction(
        fixture.preparedTransaction,
        fixture.scheme,
        fixture.expected.hash,
        {
          partyId: VECTORS_PARTY,
          commandId,
          synchronizerId: VECTORS_SYNCHRONIZER,
        },
      );
      expect(checked).toEqual({
        ok: true,
        hashHex: fixture.expected.hash,
        metadata: {
          actAs: [VECTORS_PARTY],
          commandId,
          synchronizerId: `${VECTORS_SYNCHRONIZER}::35-0`,
          preparationTimeMicros: expect.any(BigInt),
          // The captured transactions were prepared without a maxRecordTime.
        },
      });
      if (checked.ok) {
        expect(checked.metadata.preparationTimeMicros > 0n).toBe(true);
      }
      // The same transaction requested for its physical synchronizer, in upper-case hex, and with whitespace around.
      for (const [hash, synchronizerId] of [
        [fixture.expected.hash.toUpperCase(), VECTORS_SYNCHRONIZER],
        [` ${fixture.expected.hash}\n`, `${VECTORS_SYNCHRONIZER}::35-0`],
      ] as const) {
        await expect(
          checkPreparedTransaction(
            fixture.preparedTransaction,
            fixture.scheme,
            hash,
            { partyId: VECTORS_PARTY, commandId, synchronizerId },
          ),
        ).resolves.toMatchObject({ ok: true, hashHex: fixture.expected.hash });
      }
    },
  );

  it.each(CAPTURED_PREPARED_TRANSACTIONS)(
    "refuses a real participant's $scheme transaction prepared for another party, after its hash matched",
    async (fixture) => {
      const setup = await userSigned(
        () => ({
          preparedTransaction: fixture.preparedTransaction,
          preparedTransactionHashHex: fixture.expected.hash,
          hashingSchemeVersion: fixture.scheme,
        }),
        fixture.scheme,
      );
      const cause = await expectRefusedBeforeSigning(setup);
      // The subject is checked before the times (the captured transactions' preparationTime is long past).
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
          scheme: input.hashingSchemeVersion,
          ...(input.maxRecordTime !== undefined
            ? { maxRecordTime: input.maxRecordTime }
            : {}),
        });
        return built;
      }, scheme);
      await expect(
        setup.provider.request(prepareExecute("cmd-1")),
      ).resolves.toMatchObject({ tx: { status: "executed" } });
      // The backend named its scheme, and the expiry as maxRecordTime only under V3 (whose hash covers it).
      const asked = setup.ledger.prepareSubmission.mock.calls[0]![0];
      expect(asked.hashingSchemeVersion).toBe(scheme);
      expect(asked.maxRecordTime !== undefined).toBe(
        scheme === "HASHING_SCHEME_VERSION_V3",
      );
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

  it("names the same synchronizer only for the id itself or its physical form", async () => {
    const key = await createEd25519Key();
    const check = async (prepared: string) => {
      const built = await buildPreparedTransaction({
        partyId: key.partyId,
        commandId: "cmd-1",
        synchronizerId: prepared,
      });
      return checkPreparedTransaction(
        built.preparedTransaction,
        built.hashingSchemeVersion,
        built.preparedTransactionHashHex,
        { partyId: key.partyId, commandId: "cmd-1", synchronizerId: "a::1220" },
      );
    };
    await expect(check("a::1220")).resolves.toMatchObject({ ok: true });
    await expect(check("a::1220::35-0")).resolves.toMatchObject({ ok: true });
    for (const other of [
      "a::12201",
      "a::1220::35",
      "a::1220::35-0::1-1",
      "a::1220::x-0",
      "b::1220::35-0",
      "",
    ]) {
      const checked = await check(other);
      expect(checked).toMatchObject({
        ok: false,
        reason: "subject",
        field: "synchronizerId",
      });
      if (!checked.ok) {
        expectProtocolCause(checked.cause, "UNEXPECTED", "synchronizerId");
      }
    }
  });

  it.each(CAPTURED_PREPARED_TRANSACTIONS)(
    "refuses a real $scheme prepared transaction with a hash one digit off, before the app or Privy is asked",
    async (fixture) => {
      const setup = await userSigned(
        () => ({
          preparedTransaction: fixture.preparedTransaction,
          preparedTransactionHashHex: flipLast(fixture.expected.hash),
          hashingSchemeVersion: fixture.scheme,
        }),
        fixture.scheme,
      );
      const cause = await expectRefusedBeforeSigning(setup);
      expectProtocolCause(cause, "HASH_MISMATCH", "hash");
      // Neither hash is in the cause: it names the field, never a value.
      expect((cause as Error).message).not.toContain(fixture.expected.hash);
      expect((cause as Error).message).not.toContain(
        flipLast(fixture.expected.hash),
      );
    },
  );

  it("refuses the right hash under the wrong scheme label", async () => {
    const [v2] = CAPTURED_PREPARED_TRANSACTIONS.filter(
      (fixture) => fixture.scheme === "HASHING_SCHEME_VERSION_V2",
    );
    if (v2 === undefined) throw new Error("no V2 fixture");
    // A V3 backend, and a participant that labels its V2 transaction (and V2 hash) as the V3 asked for.
    const setup = await userSigned(
      () => ({
        preparedTransaction: v2.preparedTransaction,
        preparedTransactionHashHex: v2.expected.hash,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      }),
      "HASHING_SCHEME_VERSION_V3",
    );
    const cause = await expectRefusedBeforeSigning(setup);
    expectProtocolCause(cause, "HASH_MISMATCH", "hash");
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
    // A V2 transaction, which carries no maxRecordTime.
    const { backend, ledger } = await createTestBackend({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    ledger.prepareSubmission.mockImplementation(async () => ({
      ...built,
      preparedTransactionHashHex:
        built.preparedTransactionHashHex.toUpperCase(),
    }));
    const prepared = await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-1",
        commands: [MINT_OFFER_ACCEPT],
      }),
      { type: "session" },
    );
    expect(prepared).toMatchObject({
      status: 200,
      body: { result: { payloadHex: built.preparedTransactionHashHex } },
    });
  });

  it("refuses a transaction longer than a binding token without hashing it", async () => {
    const oversized = "A".repeat(MAX_BINDING_TOKEN_LENGTH + 4);
    await expect(
      checkPreparedTransaction(
        oversized,
        "HASHING_SCHEME_VERSION_V2",
        "ab".repeat(32),
        {
          partyId: VECTORS_PARTY,
          commandId: "cmd-1",
          synchronizerId: SYNCHRONIZER,
        },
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
      auth: { type: "managed", publicKeyDer: key.publicKeyDer },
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
    const errors: CantonPrivyServerErrorEvent[] = [];
    const { backend, ledger } = await createTestBackend({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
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
      publicKeyDer: key.publicKeyDer,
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
    const execute = async () =>
      backend.handle(
        envelope("execute", key, {
          operationId: forged.operationId,
          requestId: forged.requestId,
          bindingToken: forged.bindingToken,
          publicKeyDer: key.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(fromHex(signed.preparedTransactionHashHex)),
          ),
        }),
        { type: "session" },
      );
    const refused = {
      status: 500,
      body: {
        error: {
          code: -32603,
          message: "The prepared operation does not match its transaction.",
          data: { commandId: "cmd-1", submitted: false, category: "integrity" },
        },
      },
    };
    expect(await execute()).toMatchObject(refused);
    // Refused before the replay claim, so a repeat is refused the same way, never read as already submitted.
    expect(await execute()).toMatchObject(refused);
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expectProtocolCause(errors[0]?.cause, "HASH_MISMATCH", "hash");
  });
});

describe("binding the prepared transaction's subject and times", () => {
  const PARTY = `alice::1220${"ab".repeat(32)}`;
  const T = Date.parse("2026-11-20T12:00:00.000Z");
  const SKEW = 5 * 60_000;
  const metadata = (
    fields: Partial<PreparedTransactionMetadata> = {},
  ): PreparedTransactionMetadata => ({
    actAs: [PARTY],
    commandId: "cmd-1",
    synchronizerId: `${SYNCHRONIZER}::35-0`,
    preparationTimeMicros: BigInt(T) * 1_000n,
    ...fields,
  });
  const times = (
    scheme: TestHashingScheme = "HASHING_SCHEME_VERSION_V3",
    requestedNotAfterMs = T + 5 * 60_000,
  ) => ({
    scheme,
    requestedNotAfterMs,
    preparedAtMs: T,
    checkedAtMs: T + 200,
    clockSkewMs: SKEW,
  });
  const micros = (ms: number) => BigInt(ms) * 1_000n;

  it("names the first field of the subject that is not the request's", async () => {
    const subject = {
      partyId: PARTY,
      commandId: "cmd-1",
      synchronizerId: SYNCHRONIZER,
    };
    const check = async (
      fields: Partial<Parameters<typeof buildPreparedTransaction>[0]>,
      expected: Partial<typeof subject> = {},
    ) => {
      const built = await buildPreparedTransaction({
        partyId: PARTY,
        commandId: "cmd-1",
        synchronizerId: `${SYNCHRONIZER}::35-0`,
        ...fields,
      });
      return checkPreparedTransaction(
        built.preparedTransaction,
        built.hashingSchemeVersion,
        built.preparedTransactionHashHex,
        { ...subject, ...expected },
      );
    };
    await expect(check({})).resolves.toMatchObject({ ok: true });
    for (const [fields, field] of [
      [{ actAs: [PARTY, PARTY] }, "actAs"],
      [{ actAs: [] }, "actAs"],
      [{ actAs: ["bob::1220"], commandId: "other" }, "actAs"],
      [{ commandId: "other", synchronizerId: "x" }, "commandId"],
      [{ synchronizerId: "x" }, "synchronizerId"],
    ] as const) {
      const checked = await check(fields);
      expect(checked).toMatchObject({ ok: false, reason: "subject", field });
      if (!checked.ok) expectProtocolCause(checked.cause, "UNEXPECTED", field);
    }
  });

  it("refuses a request that no transaction can match as a subject refusal (a forged token's)", async () => {
    // At execute the subject comes from the binding token: one that is not a party ID, or an empty command or
    // synchronizer ID, is refused like a subject that differs, even when the transaction names the same value.
    for (const [fields, expected, field] of [
      [{ partyId: "alice" }, { partyId: "alice" }, "actAs"],
      [{ commandId: "" }, { commandId: "" }, "commandId"],
      [{ synchronizerId: "" }, { synchronizerId: "" }, "synchronizerId"],
    ] as const) {
      const built = await buildPreparedTransaction({
        partyId: PARTY,
        commandId: "cmd-1",
        synchronizerId: SYNCHRONIZER,
        ...fields,
      });
      const checked = await checkPreparedTransaction(
        built.preparedTransaction,
        built.hashingSchemeVersion,
        built.preparedTransactionHashHex,
        {
          partyId: PARTY,
          commandId: "cmd-1",
          synchronizerId: SYNCHRONIZER,
          ...expected,
        },
      );
      expect(checked).toMatchObject({ ok: false, reason: "subject", field });
      if (!checked.ok) {
        expect(checked.cause).toMatchObject({ code: "INVALID_INPUT" });
      }
    }
  });

  it("refuses a participant hash that is not 64 hex characters as a mismatch, after reading the transaction", async () => {
    const built = await buildPreparedTransaction({
      partyId: PARTY,
      commandId: "cmd-1",
    });
    const subject = {
      partyId: PARTY,
      commandId: "cmd-1",
      synchronizerId: SYNCHRONIZER,
    };
    const hashBase64 = bytesToBase64(fromHex(built.preparedTransactionHashHex));
    // The right hash as base64 (canton-protocol would read it) is still not the hex the backend issues and signs.
    for (const hash of [
      hashBase64,
      `0x${built.preparedTransactionHashHex}`,
      built.preparedTransactionHashHex.slice(2),
      "",
    ]) {
      await expect(
        checkPreparedTransaction(
          built.preparedTransaction,
          built.hashingSchemeVersion,
          hash,
          subject,
        ),
      ).resolves.toMatchObject({ ok: false, reason: "mismatch" });
    }
    // An undecodable transaction is still refused as such, whatever the hash.
    await expect(
      checkPreparedTransaction(
        "dHg=",
        "HASHING_SCHEME_VERSION_V2",
        hashBase64,
        subject,
      ),
    ).resolves.toMatchObject({ ok: false, reason: "unverifiable" });
  });

  it("fails closed when the platform cannot hash: unverifiable, never verified", async () => {
    const built = await buildPreparedTransaction({
      partyId: PARTY,
      commandId: "cmd-1",
    });
    vi.stubGlobal("crypto", {});
    try {
      const checked = await checkPreparedTransaction(
        built.preparedTransaction,
        built.hashingSchemeVersion,
        built.preparedTransactionHashHex,
        { partyId: PARTY, commandId: "cmd-1", synchronizerId: SYNCHRONIZER },
      );
      expect(checked).toMatchObject({ ok: false, reason: "unverifiable" });
      if (!checked.ok) expectProtocolCause(checked.cause, "UNSUPPORTED");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("accepts a preparationTime anywhere in the prepare call widened by the skew allowance, and nothing outside", () => {
    // The backend passes its own allowance, a constant of its own (not the deduplication margin).
    expect(CLOCK_SKEW_MS).toBe(SKEW);
    for (const at of [micros(T - SKEW), micros(T + 200 + SKEW)]) {
      expect(
        checkPreparedTransactionTimes(
          metadata({ preparationTimeMicros: at }),
          times("HASHING_SCHEME_VERSION_V2"),
        ),
      ).toEqual({ ok: true, notAfterMs: T + 5 * 60_000 });
    }
    for (const at of [
      micros(T - SKEW) - 1n,
      micros(T + 200 + SKEW) + 1n,
      0n,
      -1n,
    ]) {
      expect(
        checkPreparedTransactionTimes(
          metadata({ preparationTimeMicros: at }),
          times("HASHING_SCHEME_VERSION_V2"),
        ),
      ).toEqual({
        ok: false,
        field: "preparationTime",
        reason: "out-of-window",
      });
    }
  });

  it("requires maxRecordTime under V3 only", () => {
    expect(checkPreparedTransactionTimes(metadata(), times())).toEqual({
      ok: false,
      field: "maxRecordTime",
      reason: "missing",
    });
    expect(
      checkPreparedTransactionTimes(
        metadata(),
        times("HASHING_SCHEME_VERSION_V2"),
      ),
    ).toEqual({ ok: true, notAfterMs: T + 5 * 60_000 });
  });

  it("refuses a later maxRecordTime, clamps to an earlier one, and refuses one leaving under a second or not after preparation", () => {
    const bound = (
      ms: number,
      fields: Partial<PreparedTransactionMetadata> = {},
    ) =>
      checkPreparedTransactionTimes(
        metadata({ maxRecordTimeMicros: micros(ms), ...fields }),
        times(),
      );
    expect(bound(T + 5 * 60_000)).toEqual({
      ok: true,
      notAfterMs: T + 5 * 60_000,
    });
    expect(
      checkPreparedTransactionTimes(
        metadata({ maxRecordTimeMicros: micros(T + 5 * 60_000) + 1n }),
        times(),
      ),
    ).toEqual({ ok: false, field: "maxRecordTime", reason: "later" });
    expect(bound(T + 60_000)).toEqual({ ok: true, notAfterMs: T + 60_000 });
    expect(bound(T + 999)).toEqual({
      ok: false,
      field: "maxRecordTime",
      reason: "no-time",
    });
    // canton-protocol reads the field as int64: a maxRecordTime at or above 2^63 arrives as a time before 1970, which
    // leaves no time to sign (the CHANGELOG's one changed message), never a time that passes.
    for (const maxRecordTimeMicros of [-1n, -(2n ** 63n), 0n]) {
      expect(
        checkPreparedTransactionTimes(
          metadata({ maxRecordTimeMicros }),
          times(),
        ),
      ).toEqual({ ok: false, field: "maxRecordTime", reason: "no-time" });
    }
    // A participant clock ahead of the backend's (inside the allowance): the bound leaves the backend time to sign but
    // is at or before the transaction's own preparation.
    for (const ahead of [0, 30_000]) {
      expect(
        bound(T + 60_000, {
          preparationTimeMicros: micros(T + 60_000 + ahead),
        }),
      ).toEqual({
        ok: false,
        field: "maxRecordTime",
        reason: "not-after-preparation",
      });
    }
  });

  it("measures the second left to sign from the participant's answer, not the request", async () => {
    // checkedAtMs is T + 200: a bound at T + 1100 left a second from the request but not from the answer.
    expect(
      checkPreparedTransactionTimes(
        metadata({ maxRecordTimeMicros: micros(T + 1_100) }),
        times(),
      ),
    ).toEqual({ ok: false, field: "maxRecordTime", reason: "no-time" });
    expect(
      checkPreparedTransactionTimes(
        metadata({ maxRecordTimeMicros: micros(T + 1_200) }),
        times(),
      ),
    ).toEqual({ ok: true, notAfterMs: T + 1_200 });
  });

  it("compares a fractional clock reading without throwing", () => {
    const fractional = {
      scheme: "HASHING_SCHEME_VERSION_V3" as const,
      requestedNotAfterMs: T + 5 * 60_000 + 0.5,
      preparedAtMs: T + 0.5,
      checkedAtMs: T + 200.25,
      clockSkewMs: SKEW,
    };
    expect(
      checkPreparedTransactionTimes(
        metadata({ maxRecordTimeMicros: micros(T + 5 * 60_000) }),
        fractional,
      ),
    ).toEqual({ ok: true, notAfterMs: T + 5 * 60_000 });
    expect(
      checkPreparedTransactionTimes(
        metadata({ preparationTimeMicros: micros(T - SKEW) - 1n }),
        fractional,
      ),
    ).toEqual({ ok: false, field: "preparationTime", reason: "out-of-window" });
    // A bound exactly a second after the floored answer still leaves a second to sign.
    expect(
      checkPreparedTransactionTimes(
        metadata({ maxRecordTimeMicros: micros(T + 1_200) }),
        fractional,
      ),
    ).toEqual({ ok: true, notAfterMs: T + 1_200 });
    // Under V2 (no maxRecordTime) the expiry handed to the issuer is whole milliseconds.
    expect(
      checkPreparedTransactionTimes(metadata({}), {
        ...fractional,
        scheme: "HASHING_SCHEME_VERSION_V2",
      }),
    ).toEqual({ ok: true, notAfterMs: T + 5 * 60_000 });
    expect(microsOf(1.9)).toBe(1_000n);
    expect(() => microsOf(Number.NaN)).toThrowError(RangeError);
  });

  it("prepares and executes on an injected clock with a fractional reading, under V2 and V3", async () => {
    for (const hashingSchemeVersion of [
      "HASHING_SCHEME_VERSION_V2",
      "HASHING_SCHEME_VERSION_V3",
    ] as const) {
      const key = await createEd25519Key();
      const errors: CantonPrivyServerErrorEvent[] = [];
      // The participant prepares on the whole-millisecond clock; the backend reads half a millisecond later.
      const { backend, ledger } = await createTestBackend({
        now: () => Date.now() + 0.5,
        ledger: createTestLedger(),
        hashingSchemeVersion,
        onError: (event) => errors.push(event),
      });
      const prepared = await backend.handle(
        envelope("prepare", key, {
          commandId: "cmd-1",
          commands: [MINT_OFFER_ACCEPT],
        }),
        { type: "session" },
      );
      expect(errors).toEqual([]);
      expect(prepared.status).toBe(200);
      const op = (
        prepared.body as {
          result: {
            operationId: string;
            requestId: string;
            bindingToken: string;
            payloadHex: string;
          };
        }
      ).result;
      const executed = await backend.handle(
        envelope("execute", key, {
          operationId: op.operationId,
          requestId: op.requestId,
          bindingToken: op.bindingToken,
          publicKeyDer: key.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(fromHex(op.payloadHex)),
          ),
        }),
        { type: "session" },
      );
      expect(executed.status).toBe(200);
      expect(ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    }
  });

  it("refuses a hashingSchemeVersion other than V2, V3 or V4 when the backend is built", async () => {
    for (const hashingSchemeVersion of [
      "HASHING_SCHEME_VERSION_V5",
      "V3",
      "hashing_scheme_version_v3",
      "",
      null,
      3,
    ]) {
      await expect(
        createTestBackend({
          hashingSchemeVersion: hashingSchemeVersion as never,
        }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message:
          "hashingSchemeVersion must be HASHING_SCHEME_VERSION_V2, HASHING_SCHEME_VERSION_V3 or HASHING_SCHEME_VERSION_V4.",
      });
    }
  });

  // End to end, on the real clock: correctly hashed transactions of the right party and command, with the wrong times
  // or scheme, are refused before the app, Privy or the ledger's execute is reached.
  const MINUTE = 60_000;
  for (const [name, field, scheme, build] of [
    [
      "prepared ten minutes ago",
      "preparationTime",
      "HASHING_SCHEME_VERSION_V2",
      () => ({ preparationTimeMs: Date.now() - 10 * MINUTE }),
    ],
    [
      "prepared ten minutes from now",
      "preparationTime",
      "HASHING_SCHEME_VERSION_V2",
      () => ({ preparationTimeMs: Date.now() + 10 * MINUTE }),
    ],
    [
      "prepared at the epoch",
      "preparationTime",
      "HASHING_SCHEME_VERSION_V3",
      (input: PrepareInput) => ({
        preparationTimeMs: 0,
        maxRecordTime: input.maxRecordTime!,
      }),
    ],
    [
      "under V3 without the requested maxRecordTime",
      "maxRecordTime",
      "HASHING_SCHEME_VERSION_V3",
      () => ({}),
    ],
    [
      "whose maxRecordTime is at or before its preparationTime",
      "maxRecordTime",
      "HASHING_SCHEME_VERSION_V3",
      () => ({
        preparationTimeMs: Date.now() + 2 * MINUTE,
        maxRecordTime: new Date(Date.now() + 90_000).toISOString(),
      }),
    ],
  ] as const) {
    it(`refuses a correctly hashed transaction ${name}`, async () => {
      const setup = await userSigned(
        (input) =>
          buildPreparedTransaction({
            partyId: input.partyId,
            commandId: input.commandId,
            synchronizerId: input.synchronizerId,
            scheme: input.hashingSchemeVersion,
            ...build(input),
          }),
        scheme,
      );
      const cause = await expectRefusedBeforeSigning(setup);
      expect((cause as Error).message).toMatch(
        new RegExp(
          `^The prepared transaction's ${field} differs from the request's\\.`,
          "u",
        ),
      );
      expect(setup.errors[0]?.message).toBe(
        "The prepared transaction is not the requested command's; nothing was signed.",
      );
      // A content refusal has its own category on the wire (known gap 3).
      expect(setup.errors[0]?.category).toBe("integrity");
    });
  }

  it("refuses a transaction answered under another hashing scheme, before hashing it", async () => {
    // A V3 backend; the participant answers a correct V2 transaction and hash (V2 carries no maxRecordTime).
    const setup = await userSigned(
      (input) =>
        buildPreparedTransaction({
          partyId: input.partyId,
          commandId: input.commandId,
          synchronizerId: input.synchronizerId,
          scheme: "HASHING_SCHEME_VERSION_V2",
        }),
      "HASHING_SCHEME_VERSION_V3",
    );
    const cause = await expectRefusedBeforeSigning(setup);
    expect((cause as Error).message).toBe(
      "The prepared transaction's hashingSchemeVersion differs from the request's.",
    );
    // Before hashing: bytes the library could not even decode get the same refusal.
    const garbage = await userSigned(
      () => ({
        preparedTransaction: "dHg=",
        preparedTransactionHashHex: "ab".repeat(32),
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
      "HASHING_SCHEME_VERSION_V3",
    );
    expect(((await expectRefusedBeforeSigning(garbage)) as Error).message).toBe(
      "The prepared transaction's hashingSchemeVersion differs from the request's.",
    );
  });

  it("refuses a stale transaction before the managed wallet's policy or Privy raw signing runs", async () => {
    const key = await createEd25519Key("treasury");
    const authorizationKey = await createAuthorizationKey();
    const adapter = createManagedAdapter(key, authorizationKey, {
      existing: true,
    });
    const policy = allowAllPolicy();
    const ledger = createTestLedger();
    ledger.prepareSubmission.mockImplementation(async (input) =>
      buildPreparedTransaction({
        partyId: input.partyId,
        commandId: input.commandId,
        synchronizerId: input.synchronizerId,
        preparationTimeMs: Date.now() - 10 * MINUTE,
      }),
    );
    const { backend } = await createTestBackend({ ledger });
    const provider = await createManagedProvider({
      wallet: managedWallet(authorizationKey, adapter, { policy }),
      audience: AUDIENCE,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend,
      auth: { type: "managed", publicKeyDer: key.publicKeyDer },
    });
    await expect(
      provider.request(prepareExecute("cmd-1")),
    ).rejects.toMatchObject({
      code: -32000,
      data: { commandId: "cmd-1", submitted: false, backendCode: -32603 },
    });
    expect(policy.authorize).not.toHaveBeenCalled();
    expect(adapter.rawSign).not.toHaveBeenCalled();
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  // Defense in depth at execute: a binding token minted with the backend's own secret (a leaked secret, or a bug) whose
  // transaction is correctly hashed, but not the operation's, or not under the backend's scheme.
  const differs = (field: string) =>
    `The prepared transaction's ${field} differs from the operation's.`;
  /** Another scheme is the server's configuration, not a tampered operation, and is answered as such. */
  const SCHEME_CHANGED = {
    message:
      "The operation was prepared under another hashing scheme than this server uses; it cannot be executed here.",
    data: { category: "conflict", backendCode: "HASHING_SCHEME_CHANGED" },
  };
  const forgedRows: readonly {
    readonly name: string;
    readonly cause: string;
    readonly scheme: TestHashingScheme;
    /** The backend's own scheme, when it is not the token's. */
    readonly backendScheme?: TestHashingScheme;
    /** The answer, when it is not that the operation does not match its transaction. */
    readonly answer?: typeof SCHEME_CHANGED;
    readonly build: () => Partial<
      Parameters<typeof buildPreparedTransaction>[0]
    >;
  }[] = [
    {
      name: "for another party",
      cause: differs("actAs"),
      scheme: "HASHING_SCHEME_VERSION_V2",
      build: () => ({ actAs: [`attacker::1220${"ef".repeat(32)}`] }),
    },
    {
      name: "under another command ID",
      cause: differs("commandId"),
      scheme: "HASHING_SCHEME_VERSION_V2",
      build: () => ({ commandId: "cmd-other" }),
    },
    {
      name: "on another synchronizer",
      cause: differs("synchronizerId"),
      scheme: "HASHING_SCHEME_VERSION_V2",
      build: () => ({ synchronizerId: "other-domain::1220abcd" }),
    },
    {
      name: "prepared two days before the operation was issued",
      cause: differs("preparationTime"),
      scheme: "HASHING_SCHEME_VERSION_V2",
      build: () => ({ preparationTimeMs: Date.now() - 48 * 60 * MINUTE }),
    },
    {
      name: "prepared ten minutes after the operation was issued",
      cause: differs("preparationTime"),
      scheme: "HASHING_SCHEME_VERSION_V2",
      build: () => ({ preparationTimeMs: Date.now() + 10 * MINUTE }),
    },
    {
      name: "prepared at the epoch",
      cause: differs("preparationTime"),
      scheme: "HASHING_SCHEME_VERSION_V2",
      build: () => ({ preparationTimeMs: 0 }),
    },
    {
      name: "whose maxRecordTime is later than the operation's expiry",
      cause: differs("maxRecordTime"),
      scheme: "HASHING_SCHEME_VERSION_V3",
      build: () => ({
        maxRecordTime: new Date(Date.now() + 60 * MINUTE).toISOString(),
      }),
    },
    {
      // Read as a signed 64-bit value: before 1970, so before the transaction's preparation.
      name: "whose maxRecordTime has the high bit set",
      cause: differs("maxRecordTime"),
      scheme: "HASHING_SCHEME_VERSION_V3",
      build: () => ({ maxRecordTimeMicros: 2n ** 64n - 1n }),
    },
    {
      name: "whose maxRecordTime is at its own preparationTime",
      cause: differs("maxRecordTime"),
      scheme: "HASHING_SCHEME_VERSION_V3",
      build: () => {
        const preparationTimeMs = Date.now() - MINUTE;
        return {
          preparationTimeMs,
          maxRecordTimeMicros: BigInt(preparationTimeMs) * 1_000n + 48n,
        };
      },
    },
    {
      name: "under V3 without a maxRecordTime",
      cause: differs("maxRecordTime"),
      scheme: "HASHING_SCHEME_VERSION_V3",
      build: () => ({}),
    },
    {
      // A sibling instance still configured for V2: its operation carries no signed maxRecordTime.
      name: "under V2, to a V3 backend",
      cause:
        "The prepared operation's hashingSchemeVersion differs from the backend's.",
      answer: SCHEME_CHANGED,
      scheme: "HASHING_SCHEME_VERSION_V2",
      backendScheme: "HASHING_SCHEME_VERSION_V3",
      build: () => ({}),
    },
    {
      name: "under V3, to a V2 backend",
      cause:
        "The prepared operation's hashingSchemeVersion differs from the backend's.",
      answer: SCHEME_CHANGED,
      scheme: "HASHING_SCHEME_VERSION_V3",
      backendScheme: "HASHING_SCHEME_VERSION_V2",
      build: () => ({
        maxRecordTime: new Date(Date.now() + 4 * MINUTE).toISOString(),
      }),
    },
  ];
  for (const {
    name,
    cause,
    scheme,
    backendScheme,
    build,
    answer,
  } of forgedRows) {
    it(`refuses to execute an operation whose binding token carries a transaction ${name}`, async () => {
      const key = await createEd25519Key();
      const built = await buildPreparedTransaction({
        partyId: key.partyId,
        commandId: "cmd-1",
        scheme,
        ...build(),
      });
      const errors: CantonPrivyServerErrorEvent[] = [];
      const { backend, ledger } = await createTestBackend({
        hashingSchemeVersion: backendScheme ?? scheme,
        // A changed scheme reads as not submitted only from a store that keeps its claims.
        replayStore: {
          ...createInMemoryCantonPrivyReplayStore(),
          shared: true,
        },
        onError: (event) => errors.push(event),
      });
      const forger = await createCantonPrivyOperationIssuer({
        audience: AUDIENCE,
        secret: SECRET,
        replayStore: createInMemoryCantonPrivyReplayStore(),
      });
      const forged = await forger.issue({
        requestId: "cmd-1",
        purpose: "interactive-submission",
        partyId: key.partyId,
        publicKeyDer: key.publicKeyDer,
        synchronizerId: SYNCHRONIZER,
        payloadHex: built.preparedTransactionHashHex,
        context: { commandId: "cmd-1", hashingSchemeVersion: scheme },
        state: {
          preparedTransaction: built.preparedTransaction,
          hashingSchemeVersion: scheme,
          commandId: "cmd-1",
        },
      });
      const response = await backend.handle(
        envelope("execute", key, {
          operationId: forged.operationId,
          requestId: forged.requestId,
          bindingToken: forged.bindingToken,
          publicKeyDer: key.publicKeyDer,
          signatureBase64: bytesToBase64(
            await key.sign(fromHex(built.preparedTransactionHashHex)),
          ),
        }),
        { type: "session" },
      );
      expect(response).toMatchObject({
        status: 500,
        body: {
          error: {
            code: -32603,
            message:
              answer?.message ??
              "The prepared operation does not match its transaction.",
            data: { commandId: "cmd-1", submitted: false, ...answer?.data },
          },
        },
      });
      expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
      expect((errors[0]?.cause as Error).message).toBe(cause);
    });
  }

  it.each([
    ["does not say it keeps its claims", {}],
    ["cannot look a claim up", { shared: true, isClaimed: undefined }],
  ] as const)(
    "answers outcome unknown after a scheme change when the replay store %s",
    async (_name, store) => {
      const key = await createEd25519Key();
      const session = { type: "session" } as const;
      const before = await createTestBackend({
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      });
      const prepared = (
        (await before.backend.handle(
          envelope("prepare", key, {
            commandId: "cmd-1",
            commands: [MINT_OFFER_ACCEPT],
          }),
          session,
        )) as { body: { result: CantonPrivyPreparedOperation } }
      ).body.result;
      const executeBody = envelope("execute", key, {
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        bindingToken: prepared.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: bytesToBase64(
          await key.sign(fromHex(prepared.payloadHex)),
        ),
      });
      await expect(
        before.backend.handle(executeBody, session),
      ).resolves.toMatchObject({ status: 200 });
      // Restarted under the new scheme: this process never saw the claim.
      const { isClaimed, ...memory } = createInMemoryCantonPrivyReplayStore();
      const { backend, ledger } = await createTestBackend({
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
        replayStore: {
          ...memory,
          ...("isClaimed" in store ? {} : { isClaimed: isClaimed! }),
          ...("shared" in store ? { shared: true as const } : {}),
        },
      });
      const { body } = (await backend.handle(executeBody, session)) as {
        body: { error: { code: number; data: object } };
      };
      expect(body.error.code).toBe(-32002);
      expect(body.error.data).toEqual({ commandId: "cmd-1" });
      expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    },
  );

  it("answers a replay to a server under another scheme as outcome unknown, never not submitted", async () => {
    const key = await createEd25519Key();
    const memory = createInMemoryCantonPrivyReplayStore();
    let storeDown = false;
    const errors: CantonPrivyServerErrorEvent[] = [];
    const options = {
      replayStore: {
        ...memory,
        isClaimed: async (input: { readonly operationId: string }) => {
          if (storeDown) throw new Error("store down");
          return memory.isClaimed!(input);
        },
        shared: true as const,
      },
      onError: (event: CantonPrivyServerErrorEvent) => errors.push(event),
    };
    const before = await createTestBackend({
      ...options,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    const after = await createTestBackend({
      ...options,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    const session = { type: "session" } as const;
    const prepared = (
      (await before.backend.handle(
        envelope("prepare", key, {
          commandId: "cmd-1",
          commands: [MINT_OFFER_ACCEPT],
        }),
        session,
      )) as { body: { result: CantonPrivyPreparedOperation } }
    ).body.result;
    const executeBody = envelope("execute", key, {
      operationId: prepared.operationId,
      requestId: prepared.requestId,
      bindingToken: prepared.bindingToken,
      publicKeyDer: key.publicKeyDer,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(prepared.payloadHex)),
      ),
    });
    const unknown = {
      body: {
        error: {
          code: -32002,
          message:
            "This operation may already have been submitted; its outcome is unknown.",
          data: { commandId: "cmd-1" },
        },
      },
    };
    // Not executed yet, but the store cannot say so.
    storeDown = true;
    const unanswered = await after.backend.handle(executeBody, session);
    expect(unanswered).toMatchObject(unknown);
    storeDown = false;
    // Unclaimed: refused as not submitted, and the server it was prepared on still executes it.
    await expect(
      after.backend.handle(executeBody, session),
    ).resolves.toMatchObject({
      body: { error: { code: -32603, data: { submitted: false } } },
    });
    await expect(
      before.backend.handle(executeBody, session),
    ).resolves.toMatchObject({ status: 200 });
    // Its answer was lost: sent again, it must not read as safe to prepare again.
    const replay = await after.backend.handle(executeBody, session);
    expect(replay).toMatchObject(unknown);
    for (const { body } of [unanswered, replay]) {
      expect(
        (body as { error: { data: object } }).error.data,
      ).not.toHaveProperty("submitted");
    }
    expect((errors.at(-1)?.cause as Error).message).toBe(
      "The prepared operation's hashingSchemeVersion differs from the backend's.",
    );
    // onError names the refusal the caller got named; an unknown outcome is never named a scheme change.
    expect(errors.map(({ code, backendCode }) => [code, backendCode])).toEqual([
      [-32002, undefined],
      [-32603, "HASHING_SCHEME_CHANGED"],
      [-32002, undefined],
    ]);
    expect(after.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses to execute a forged binding token with an empty command ID as not submitted, even over a matching transaction", async () => {
    const key = await createEd25519Key();
    // The transaction names the same (empty) command ID the token carries.
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "",
    });
    const errors: CantonPrivyServerErrorEvent[] = [];
    const { backend, ledger } = await createTestBackend({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      onError: (event) => errors.push(event),
    });
    const forger = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    const forged = await forger.issue({
      requestId: "cmd-1",
      purpose: "interactive-submission",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex: built.preparedTransactionHashHex,
      context: {
        commandId: "",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      },
      state: {
        preparedTransaction: built.preparedTransaction,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        commandId: "",
      },
    });
    const response = await backend.handle(
      envelope("execute", key, {
        operationId: forged.operationId,
        requestId: forged.requestId,
        bindingToken: forged.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: bytesToBase64(
          await key.sign(fromHex(built.preparedTransactionHashHex)),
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
          data: { submitted: false },
        },
      },
    });
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    expect((errors[0]?.cause as Error).message).toBe(differs("commandId"));
  });

  it("answers every prepare failure as not submitted, a ledger port failure included", async () => {
    const key = await createEd25519Key();
    const ledger = createTestLedger();
    ledger.prepareSubmission.mockRejectedValueOnce(new Error("down"));
    const { backend } = await createTestBackend({ ledger });
    const response = await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-1",
        commands: [MINT_OFFER_ACCEPT],
      }),
      { type: "session" },
    );
    expect(response).toMatchObject({
      body: { error: { data: { submitted: false } } },
    });
  });

  it("refuses to execute a binding token that carries no transaction as not submitted", async () => {
    const key = await createEd25519Key();
    const { backend, ledger } = await createTestBackend();
    const forger = await createCantonPrivyOperationIssuer({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: createInMemoryCantonPrivyReplayStore(),
    });
    const payloadHex = "ab".repeat(32);
    const forged = await forger.issue({
      requestId: "cmd-1",
      purpose: "interactive-submission",
      partyId: key.partyId,
      publicKeyDer: key.publicKeyDer,
      synchronizerId: SYNCHRONIZER,
      payloadHex,
      state: { commandId: "cmd-1" },
    });
    const response = await backend.handle(
      envelope("execute", key, {
        operationId: forged.operationId,
        requestId: forged.requestId,
        bindingToken: forged.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: bytesToBase64(await key.sign(fromHex(payloadHex))),
      }),
      { type: "session" },
    );
    expect(response).toMatchObject({
      status: 500,
      body: {
        error: {
          code: -32603,
          message: "The prepared operation carries no transaction.",
          data: { submitted: false },
        },
      },
    });
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("executes a 24-hour operation prepared at the skew limit when the ledger round-trip moved its issue later", async () => {
    // Execute's preparationTime floor (the expiry less the lifetime ceiling and the skew) is never above prepare's (the
    // start of the prepare call less the skew): the expiry counts from the start of the prepare call, so the ledger
    // round-trip shortens the operation's life rather than moving the floor.
    let clock = Date.now();
    const key = await createEd25519Key();
    const ledger = createTestLedger({ now: () => clock });
    ledger.prepareSubmission.mockImplementation(async (input) => {
      const startedAt = clock;
      clock += 2 * MINUTE;
      return buildPreparedTransaction({
        partyId: input.partyId,
        commandId: input.commandId,
        synchronizerId: input.synchronizerId,
        preparationTimeMs: startedAt - 4 * MINUTE,
        scheme: input.hashingSchemeVersion,
        ...(input.hashingSchemeVersion !== "HASHING_SCHEME_VERSION_V2"
          ? { maxRecordTime: input.maxRecordTime }
          : {}),
      });
    });
    const { backend } = await createTestBackend({
      now: () => clock,
      ledger,
      ttlMs: 24 * 60 * MINUTE,
    });
    const prepared = await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-1",
        commands: [MINT_OFFER_ACCEPT],
      }),
      { type: "session" },
    );
    expect(prepared.status).toBe(200);
    const op = (
      prepared.body as {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
          expiresAt: string;
          issuedAt: string;
        };
      }
    ).result;
    expect(Date.parse(op.expiresAt) - Date.parse(op.issuedAt)).toBe(
      24 * 60 * MINUTE - 2 * MINUTE,
    );
    const executed = await backend.handle(
      envelope("execute", key, {
        operationId: op.operationId,
        requestId: op.requestId,
        bindingToken: op.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: bytesToBase64(await key.sign(fromHex(op.payloadHex))),
      }),
      { type: "session" },
    );
    expect(executed.status).toBe(200);
    expect(ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("executes a V3 operation whose transaction carries its expiry as maxRecordTime", async () => {
    // The control for the rows above: the same token path, with the operation's own transaction.
    const key = await createEd25519Key();
    const { backend, ledger } = await createTestBackend({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    const prepared = await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-1",
        commands: [MINT_OFFER_ACCEPT],
      }),
      { type: "session" },
    );
    const op = (
      prepared.body as {
        result: {
          operationId: string;
          requestId: string;
          bindingToken: string;
          payloadHex: string;
        };
      }
    ).result;
    const executed = await backend.handle(
      envelope("execute", key, {
        operationId: op.operationId,
        requestId: op.requestId,
        bindingToken: op.bindingToken,
        publicKeyDer: key.publicKeyDer,
        signatureBase64: bytesToBase64(await key.sign(fromHex(op.payloadHex))),
      }),
      { type: "session" },
    );
    expect(executed.status).toBe(200);
    expect(ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });
});
