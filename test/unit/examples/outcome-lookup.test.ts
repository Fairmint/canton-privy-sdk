/**
 * The outcome-lookup example against the SDK's own server and a fake participant that deduplicates by publication time,
 * enforces `maxRecordTime`, can fall behind its synchronizer, prune, or be replaced. The rows are in the
 * example's own SQL, run on SQLite. Every payment is `order-1`; each test counts how often it executed.
 */
import { DatabaseSync } from "node:sqlite";

import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  type Attempt,
  findOutcome,
  recordAttempt,
  recordPrepared,
  settleAttempt,
} from "../../../examples/outcome-lookup/attempts.js";
import {
  ATTEMPTS_TABLE_SQL,
  postgresAttempts,
  type PostgresAttemptStore,
} from "../../../examples/outcome-lookup/postgres.js";
import type { CantonPrivyPreparedOperation } from "../../../src/index.js";
import { createPrivyCantonSigner } from "../../../src/privy-node.js";
import {
  type CantonLedgerApi,
  type CantonPrivyServer,
  createCantonPrivyServer,
} from "../../../src/server.js";
import {
  AUDIENCE,
  buildPreparedTransaction,
  createEd25519Key,
  NETWORK_ID,
  SECRET,
  SYNCHRONIZER,
  type TestHashingScheme,
  type TestKey,
} from "../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
} from "../../support/privy-api.js";

const START = Date.parse("2026-12-22T10:00:00.000Z");
/** Moves the clock to `minutes` after the start. */
const at = (minutes: number) => vi.setSystemTime(START + minutes * 60_000);

interface Executed {
  readonly commandId: string;
  readonly updateId: string;
  readonly offset: number;
  readonly publishedAt: number;
}

interface PrepareBody {
  readonly actAs: readonly string[];
  readonly commandId: string;
  readonly hashingSchemeVersion: TestHashingScheme;
  readonly maxRecordTime?: string;
}

class FakeParticipant {
  offset = 100;
  /** False: it is behind its synchronizer. It still answers reads. */
  connected = true;
  /** The next execute reaches the synchronizer, and its answer is lost. */
  loseAnswer = false;
  /** The next execute fails before it reaches the synchronizer. */
  dropNext = false;
  prunedTo = 0;
  published: Executed[] = [];
  /** Which synchronizer its checkpoints name; undefined: it sends none. */
  checkpointFor: string | undefined = SYNCHRONIZER;
  /** The `/v2/updates` reads it got. */
  reads: { query: Record<string, number>; body: Record<string, unknown> }[] =
    [];
  readonly #prepared = new Map<string, PrepareBody>();
  #sequenced: { commandId: string; updateId: string }[] = [];
  #recordTime = Date.now();
  #updates = 0;

  /** Processes what the synchronizer has, when connected. */
  catchUp(): void {
    if (!this.connected) return;
    this.#recordTime = Date.now();
    for (const transaction of this.#sequenced.splice(0)) {
      this.offset += 1;
      this.published.push({
        ...transaction,
        offset: this.offset,
        publishedAt: Date.now(),
      });
    }
  }

  readonly api: CantonLedgerApi = {
    request: async ({ params }) => {
      this.catchUp();
      const { resource } = params;
      if (resource === "/v2/state/ledger-end") return { offset: this.offset };
      if (resource.endsWith("/prepare")) {
        return this.#prepare(params.body as PrepareBody);
      }
      if (resource.endsWith("/executeAndWait")) {
        return this.#execute(
          params.body as {
            preparedTransaction: string;
            deduplicationPeriod: {
              DeduplicationDuration: { value: { seconds: number } };
            };
          },
        );
      }
      if (resource === "/v2/updates") {
        const body = params.body as Record<string, unknown>;
        const query = params.query as Record<string, number>;
        this.reads.push({ query, body });
        return this.#updatesPage(query, body);
      }
      if (resource === "/v2/commands/completions") return [];
      throw new Error(`Unexpected ${resource}`);
    },
  };

  async #prepare(body: PrepareBody) {
    const prepared = await buildPreparedTransaction({
      partyId: body.actAs[0]!,
      commandId: body.commandId,
      note: crypto.randomUUID(),
      scheme: body.hashingSchemeVersion,
      ...(body.maxRecordTime !== undefined
        ? { maxRecordTime: body.maxRecordTime }
        : {}),
    });
    this.#prepared.set(prepared.preparedTransaction, body);
    return {
      preparedTransaction: prepared.preparedTransaction,
      preparedTransactionHash: Buffer.from(
        prepared.preparedTransactionHashHex,
        "hex",
      ).toString("base64"),
      hashingSchemeVersion: prepared.hashingSchemeVersion,
    };
  }

  #execute(body: {
    preparedTransaction: string;
    deduplicationPeriod: {
      DeduplicationDuration: { value: { seconds: number } };
    };
  }) {
    const { commandId, maxRecordTime } = this.#prepared.get(
      body.preparedTransaction,
    )!;
    const refuse = (code: string) =>
      Object.assign(new Error(code), { status: 409, context: { code } });
    const lost = new Error("socket hang up");
    if (this.dropNext) {
      this.dropNext = false;
      throw lost;
    }
    if (this.#sequenced.some((sent) => sent.commandId === commandId)) {
      throw refuse("SUBMISSION_ALREADY_IN_FLIGHT");
    }
    const { seconds } = body.deduplicationPeriod.DeduplicationDuration.value;
    const since = Date.now() - seconds * 1_000;
    if (
      this.published.some(
        (done) => done.commandId === commandId && done.publishedAt >= since,
      )
    ) {
      throw refuse("DUPLICATE_COMMAND");
    }
    if (maxRecordTime !== undefined && Date.now() > Date.parse(maxRecordTime)) {
      throw refuse("LOCAL_VERDICT_MAX_RECORD_TIME_EXCEEDED");
    }
    this.#updates += 1;
    const updateId = `update-${this.#updates}`;
    this.#sequenced.push({ commandId, updateId });
    this.catchUp();
    if (this.loseAnswer) {
      this.loseAnswer = false;
      throw lost;
    }
    return { updateId, completionOffset: this.offset };
  }

  #updatesPage(query: Record<string, number>, body: Record<string, unknown>) {
    const begin = body["beginExclusive"] as number;
    const end = body["endInclusive"] as number | undefined;
    if (begin < this.prunedTo) throw new Error("PRUNED");
    const { includeTransactions: asked } = body["updateFormat"] as {
      includeTransactions?: {
        eventFormat: { filtersByParty: Record<string, unknown> };
        transactionShape: string;
      };
    };
    // As the ledger does: another party's filter finds none of the payment's transactions. The ACS-delta shape can
    // leave some out.
    const transactions =
      asked === undefined ||
      !Object.hasOwn(asked.eventFormat.filtersByParty, key.partyId) ||
      asked.transactionShape !== "TRANSACTION_SHAPE_LEDGER_EFFECTS"
        ? []
        : this.published
            .filter(
              ({ offset }) => offset > begin && offset <= (end ?? Infinity),
            )
            .map((value) => ({ update: { Transaction: { value } } }));
    // Canton adds checkpoints to an open-ended read only.
    const checkpoints =
      end !== undefined || this.checkpointFor === undefined
        ? []
        : [
            {
              update: {
                OffsetCheckpoint: {
                  value: {
                    offset: this.offset,
                    synchronizerTimes: [
                      {
                        synchronizerId: this.checkpointFor,
                        recordTime: new Date(this.#recordTime).toISOString(),
                      },
                    ],
                  },
                },
              },
            },
          ];
    return [...transactions, ...checkpoints].slice(0, query["limit"]);
  }
}

/** `postgres.ts` on SQLite, which runs the same statements once it has Postgres's `LEAST` and `GREATEST`. */
function sqliteAttempts(): PostgresAttemptStore {
  const db = new DatabaseSync(":memory:");
  db.function("least", (a, b) => (a! < b! ? a! : b!));
  db.function("greatest", (a, b) => (a! > b! ? a! : b!));
  db.exec(ATTEMPTS_TABLE_SQL);
  return postgresAttempts({
    query: async (text, values = []) => ({
      rows: db
        .prepare(text)
        .all(
          Object.fromEntries(
            values.map((value, i) => [
              `$${i + 1}`,
              typeof value === "boolean"
                ? Number(value)
                : (value as string | number),
            ]),
          ),
        ),
    }),
  });
}

let key: TestKey;
let participant: FakeParticipant;
let attempts: PostgresAttemptStore;
let server: CantonPrivyServer<unknown>;

async function start(hashingSchemeVersion?: TestHashingScheme) {
  server = await createCantonPrivyServer<unknown>({
    // The server keeps its port: a replaced participant answers behind the same one.
    ledgerApi: {
      request: (args, options) => participant.api.request(args, options),
    },
    userId: "app",
    secret: SECRET,
    audience: AUDIENCE,
    networkId: NETWORK_ID,
    synchronizerId: SYNCHRONIZER,
    authenticate: async () => ({ subject: "user" }),
    policy: {
      writes: () => true,
      account: async (_caller, claimed) => claimed,
      commands: { check: async () => ({ allow: true }) },
    },
    ...(hashingSchemeVersion !== undefined ? { hashingSchemeVersion } : {}),
  });
}

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  at(0);
  key = await createEd25519Key();
  participant = new FakeParticipant();
  attempts = sqliteAttempts();
  await start();
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

interface Answer {
  readonly result?: unknown;
  readonly error?: {
    readonly code: number;
    readonly message: string;
    readonly data?: Readonly<Record<string, unknown>>;
  };
}

async function post(op: string, params: unknown): Promise<Answer> {
  const request = new Request("https://app.example.com/api/canton", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      protocol: "canton-privy-rpc",
      version: 1,
      op,
      account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
      params,
    }),
  });
  const response = await recordPrepared(
    await server.handle(request),
    participant.api,
    attempts,
  );
  return (await response.json()) as Answer;
}

/** What the page does before the user decides. */
const prepare = () =>
  post("prepare", {
    commandId: "order-1",
    commands: [
      {
        CreateCommand: {
          templateId: "#app:Pay:Payment",
          createArguments: { amount: "10" },
        },
      },
    ],
  });

/** The user approves what `prepare` answered. */
async function approve(prepared: Answer): Promise<Answer> {
  if (prepared.result === undefined) return prepared;
  const operation = prepared.result as CantonPrivyPreparedOperation;
  return post("execute", {
    operationId: operation.operationId,
    requestId: operation.requestId,
    bindingToken: operation.bindingToken,
    publicKeyDer: key.publicKeyDer,
    signatureBase64: Buffer.from(
      await key.signHex(operation.payloadHex),
      "hex",
    ).toString("base64"),
  });
}
const pay = async () => approve(await prepare());

/** The app's job: the outcome of each open row, or that the lookup failed. */
async function job(): Promise<string[]> {
  const seen: string[] = [];
  for (const attempt of await attempts.open()) {
    seen.push(
      await settleAttempt(participant.api, attempts, attempt).then(
        ({ status }) => status,
        () => "failed",
      ),
    );
  }
  return seen;
}

const row = () => attempts.find(key.partyId, "order-1");
function timesExecuted(): number {
  participant.connected = true;
  participant.catchUp();
  return participant.published.filter((done) => done.commandId === "order-1")
    .length;
}
const LOST = { error: { code: -32002 } };
const PAID = { result: { updateId: "update-1" } };
const ALREADY_PAID = {
  error: { code: -32000, message: "This payment was already made." },
};
const NOT_YET = {
  error: {
    code: -32000,
    message: "An earlier attempt may still go through. Try again later.",
    data: { submitted: false },
  },
};
const NOT_RECORDED = {
  error: {
    code: -32000,
    message: "The payment could not be recorded. Try again in a minute.",
    data: { submitted: false },
  },
};

describe("a payment that may be sent again", () => {
  it("is paid after the user declined it", async () => {
    await prepare();
    at(2);
    expect(await pay()).toMatchObject(PAID);
    expect(await job()).toEqual(["executed"]);
    expect(timesExecuted()).toBe(1);
  });

  it("is sent again once the first one expired", async () => {
    await prepare();
    at(4);
    expect(await job()).toEqual(["unknown"]);
    at(6);
    expect(await job()).toEqual(["not-executed"]);
    expect(await row()).toBeUndefined();
    expect(await pay()).toMatchObject(PAID);
    expect(timesExecuted()).toBe(1);
  });

  it("is sent again after an execute that never reached the ledger, job or no job", async () => {
    participant.dropNext = true;
    expect(await pay()).toMatchObject(LOST);
    at(6);
    expect(await pay()).toMatchObject(PAID);
    expect(timesExecuted()).toBe(1);
  });
});

describe("a payment the ledger may not deduplicate for long enough", () => {
  it("is not signed again under V2 while the first is open", async () => {
    await start("HASHING_SCHEME_VERSION_V2");
    const first = await prepare();
    at(4);
    expect(await pay()).toMatchObject(NOT_YET);
    // Sent late: it was the only one that could be.
    expect(await approve(first)).toMatchObject(PAID);
    expect(timesExecuted()).toBe(1);
  });

  it("is not signed again under V3 while one prepared under V2 is open", async () => {
    await start("HASHING_SCHEME_VERSION_V2");
    await prepare();
    await start("HASHING_SCHEME_VERSION_V3");
    expect(await pay()).toMatchObject(NOT_YET);
    at(25 * 60 + 6);
    expect(await pay()).toMatchObject(PAID);
    expect(timesExecuted()).toBe(1);
  });

  it("lets one of two prepares at once be signed", async () => {
    await start("HASHING_SCHEME_VERSION_V2");
    // Both look for an earlier row before either saves one.
    const { find } = attempts;
    let bothLooked!: () => void;
    const looked = new Promise<void>((resolve) => (bothLooked = resolve));
    let looks = 0;
    attempts.find = async (...args) => {
      const found = await find(...args);
      if ((looks += 1) === 2) bothLooked();
      await looked;
      return found;
    };
    const answers = await Promise.all([prepare(), prepare()]);
    attempts.find = find;
    expect(answers.filter(({ result }) => result !== undefined)).toHaveLength(
      1,
    );
    expect(answers.find(({ error }) => error !== undefined)).toMatchObject(
      NOT_YET,
    );
    for (const answer of answers) await approve(answer);
    expect(timesExecuted()).toBe(1);
  });

  it("records the same server-prepared transaction twice, until it expires", async () => {
    await start("HASHING_SCHEME_VERSION_V2");
    const operation = (await prepare()).result as CantonPrivyPreparedOperation;
    const again = () => recordAttempt(participant.api, attempts, operation);
    const saved = await row();
    await again();
    expect(await row()).toEqual(saved);
    participant.connected = false;
    at(25 * 60 + 6);
    await expect(again()).rejects.toThrow("Try again later");
  });
});

describe("a payment that executed", () => {
  it("is found after its answer was lost, and never signed again", async () => {
    participant.loseAnswer = true;
    expect(await pay()).toMatchObject(LOST);
    at(1);
    expect(await job()).toEqual(["executed"]);
    expect(await row()).toMatchObject({ updateId: "update-1" });
    at(20);
    expect(await pay()).toMatchObject(ALREADY_PAID);
    expect(timesExecuted()).toBe(1);
  });

  it("is refused while the ledger still deduplicates", async () => {
    participant.loseAnswer = true;
    const declined = await prepare();
    expect(await pay()).toMatchObject(LOST);
    // Both were prepared before either executed.
    expect(await approve(declined)).toMatchObject(LOST);
    expect(timesExecuted()).toBe(1);
  });

  it("is found by the next prepare when the job never ran", async () => {
    participant.loseAnswer = true;
    await pay();
    at(11);
    expect(await pay()).toMatchObject(ALREADY_PAID);
    expect(await row()).toMatchObject({ updateId: "update-1" });
    expect(timesExecuted()).toBe(1);
  });

  it("is not sent again while the participant is behind the synchronizer", async () => {
    participant.connected = false;
    participant.loseAnswer = true;
    await pay();
    at(11);
    expect(await job()).toEqual(["unknown"]);
    expect(await pay()).toMatchObject(NOT_YET);
    participant.connected = true;
    at(30);
    expect(await pay()).toMatchObject(ALREADY_PAID);
    expect(timesExecuted()).toBe(1);
  });

  it("is not taken for lost when the participant catches up during the lookup", async () => {
    participant.connected = false;
    participant.loseAnswer = true;
    await pay();
    at(11);
    // It processes the payment, and passes the expiry, right after the lookup's first read.
    const api: CantonLedgerApi = {
      request: async (args, options) => {
        const answer = await participant.api.request(args, options);
        participant.connected = true;
        return answer;
      },
    };
    const outcome = await findOutcome(api, (await row())!);
    expect(outcome.status).not.toBe("not-executed");
    expect(timesExecuted()).toBe(1);
  });

  it("is not sent again when the participant pruned past its start", async () => {
    participant.loseAnswer = true;
    await pay();
    participant.prunedTo = 101;
    at(11);
    expect(await job()).toEqual(["failed"]);
    expect(await pay()).toMatchObject(NOT_RECORDED);
    expect(await attempts.open()).toHaveLength(1);
    expect(timesExecuted()).toBe(1);
  });

  it("is not sent again to another participant whose ledger ends before the attempt", async () => {
    participant.loseAnswer = true;
    await pay();
    const first = participant;
    participant = new FakeParticipant();
    participant.offset = 7;
    at(60);
    expect(await job()).toEqual(["failed"]);
    expect(await pay()).toMatchObject(NOT_RECORDED);
    expect(first.published.length + timesExecuted()).toBe(1);
  });

  it("is found behind more than one page of the party's transactions", async () => {
    participant.loseAnswer = true;
    await prepare();
    for (let i = 0; i < 250; i += 1) {
      participant.offset += 1;
      participant.published.push({
        commandId: `other-${i}`,
        updateId: `other-${i}`,
        offset: participant.offset,
        publishedAt: Date.now(),
      });
    }
    await pay();
    expect(await job()).toEqual(["executed"]);
    expect(participant.reads.map(({ body }) => body["beginExclusive"])).toEqual(
      // The second prepare's lookup, then the job's.
      [100, 200, 300, 100, 200, 300],
    );
  });
});

describe("findOutcome", () => {
  const attempt = (): Attempt => ({
    partyId: key.partyId,
    commandId: "order-1",
    operationId: "op-1",
    synchronizerId: SYNCHRONIZER,
    beginExclusive: 100,
    expiresAt: new Date(START).toISOString(),
    deduplicated: true,
  });
  const find = (change: Partial<Attempt> = {}) =>
    findOutcome(participant.api, { ...attempt(), ...change });

  it("is not-executed only when a checkpoint of the attempt's synchronizer is past the expiry", async () => {
    at(60);
    expect(await find()).toEqual({ status: "not-executed" });
    participant.checkpointFor = "other::1220";
    expect(await find()).toEqual({ status: "unknown" });
    participant.checkpointFor = undefined;
    expect(await find()).toEqual({ status: "unknown" });
  });

  it("is unknown at the expiry itself, and for an expiry it cannot read", async () => {
    participant.connected = false; // the ledger's time stays at the expiry
    at(60);
    expect(await find()).toEqual({ status: "unknown" });
    participant.connected = true;
    expect(await find({ expiresAt: "soon" })).toEqual({ status: "unknown" });
  });

  it("sends the idle timeout with the open-ended read only", async () => {
    participant.offset = 101;
    at(60);
    await find();
    expect(participant.reads.map(({ query }) => query)).toEqual([
      { limit: 20, stream_idle_timeout_ms: 2_000 },
      { limit: 100 },
    ]);
    expect(participant.reads[0]!.body).not.toHaveProperty("endInclusive");
    expect(participant.reads[1]!.body).toMatchObject({ endInclusive: 101 });
  });

  it("rejects a page that does not advance, and a ledger end without an offset", async () => {
    const api = (end: object): CantonLedgerApi => {
      let pages = 0;
      return {
        request: async ({ params }) => {
          if (params.resource !== "/v2/updates") return end;
          if (++pages > 1) throw new Error("read the same page again");
          return [{ update: { Reassignment: { value: { offset: 101 } } } }];
        },
      };
    };
    await expect(findOutcome(api({ offset: 101 }), attempt())).rejects.toThrow(
      "did not advance",
    );
    await expect(findOutcome(api({}), attempt())).rejects.toThrow(
      "no ledger end",
    );
  });

  it("rejects an answer that is no list", async () => {
    at(60);
    const api: CantonLedgerApi = {
      request: async ({ params }) =>
        params.resource === "/v2/updates" ? {} : { offset: 101 },
    };
    await expect(findOutcome(api, attempt())).rejects.toThrow("no list");
  });
});

describe("recordAttempt", () => {
  it("keeps the first start and the last expiry", async () => {
    await prepare();
    participant.offset = 150;
    at(3);
    await prepare();
    expect(await row()).toMatchObject({
      beginExclusive: 100,
      expiresAt: new Date(START + 8 * 60_000).toISOString(),
    });
  });

  it("waits out the preparation-time tolerance under V2, which signs no expiry", async () => {
    await start("HASHING_SCHEME_VERSION_V2");
    participant.dropNext = true;
    await pay();
    at(24 * 60 + 5);
    expect(await job()).toEqual(["unknown"]);
    at(25 * 60 + 6);
    expect(await job()).toEqual(["not-executed"]);
  });

  it.each(["HASHING_SCHEME_VERSION_V3", "HASHING_SCHEME_VERSION_V4"] as const)(
    "keeps the signed expiry under %s",
    async (scheme) => {
      await start(scheme);
      const { result } = await prepare();
      const { expiresAt } = result as CantonPrivyPreparedOperation;
      expect(await row()).toMatchObject({ expiresAt });
    },
  );

  it.each([
    // V2 signs no expiry: 25 hours after the preparation.
    { scheme: "HASHING_SCHEME_VERSION_V2", expiresAfter: 25 * 60 },
    { scheme: "HASHING_SCHEME_VERSION_V3", expiresAfter: 5 },
  ] as const)(
    "records what a standalone signer signs under $scheme",
    async ({ scheme, expiresAfter }) => {
      const signer = await createPrivyCantonSigner({
        client: new PrivyClient({
          appId: APP_ID,
          appSecret: APP_SECRET,
          apiUrl: API_URL,
          fetch: createFakePrivyApi(key).fetch,
          maxRetries: 0,
          logLevel: "off",
        }),
        authorizationKey: (await generateP256KeyPair()).privateKey,
        wallet: { resourceKey: "treasury", create: true },
        policy: {
          id: "treasury-v1",
          privyPolicyIds: ["policy-1"],
          authorize: async (intent) => {
            if (intent.kind !== "transaction") throw new Error(intent.kind);
            await recordAttempt(participant.api, attempts, intent.prepared);
            return { allow: true, decisionId: "decision-1" };
          },
        },
      });
      if (signer.kind !== "key")
        throw new Error("expected a single-key wallet");
      const expiry = new Date(START + expiresAfter * 60_000).toISOString();
      const prepared = await buildPreparedTransaction({
        partyId: key.partyId,
        commandId: "order-1",
        scheme,
        // The physical form, as a participant writes it in a prepared transaction.
        synchronizerId: `${SYNCHRONIZER}::34-0`,
        ...(scheme === "HASHING_SCHEME_VERSION_V3"
          ? { maxRecordTime: expiry }
          : {}),
      });
      await signer.signPreparedTransaction({
        preparedTransaction: prepared.preparedTransaction,
        preparedTransactionHash: prepared.preparedTransactionHashHex,
        hashingSchemeVersion: scheme,
      });
      expect(await row()).toMatchObject({ expiresAt: expiry });
      // The app sends it with a deduplication period of its own, so nothing else is signed while it is open.
      expect(await prepare()).toMatchObject(NOT_YET);
      at(expiresAfter + 1);
      expect(await job()).toEqual(["not-executed"]);
    },
  );

  it("leaves every other answer of the route alone", async () => {
    expect(await post("prepare", {})).toMatchObject({
      error: { code: -32602 },
    });
    expect(await attempts.open()).toEqual([]);
  });

  it("rejects when the row cannot be saved, so a policy that calls it signs nothing", async () => {
    const { result } = await prepare();
    await attempts.remove((await row())!);
    attempts.save = async () => {
      throw new Error("database down");
    };
    await expect(
      recordAttempt(
        participant.api,
        attempts,
        result as CantonPrivyPreparedOperation,
      ),
    ).rejects.toThrow("database down");
    expect(await prepare()).toMatchObject(NOT_RECORDED);
  });
});

describe("postgresAttempts", () => {
  const values = {
    party_id: "alice::1220",
    command_id: "order-1",
    operation_id: "op-1",
    synchronizer_id: SYNCHRONIZER,
    begin_exclusive: "100",
    expires_at: new Date(START + 1),
    deduplicated: true,
    update_id: null,
  };

  it("reads a bigint string and a Date back as the attempt's types", async () => {
    const store = postgresAttempts({ query: async () => ({ rows: [values] }) });
    const expected: Attempt = {
      partyId: "alice::1220",
      commandId: "order-1",
      operationId: "op-1",
      synchronizerId: SYNCHRONIZER,
      beginExclusive: 100,
      expiresAt: "2026-12-22T10:00:00.001Z",
      deduplicated: true,
    };
    expect(await store.find("alice::1220", "order-1")).toEqual(expected);
    expect(await store.open()).toEqual([expected]);
  });

  it.each([
    ["t", true],
    [1, true],
    ["f", false],
    ["false", false],
    [0, false],
    [null, false],
  ])("reads a driver's boolean %j as %s", async (deduplicated, read) => {
    const store = postgresAttempts({
      query: async () => ({ rows: [{ ...values, deduplicated }] }),
    });
    expect(await store.find("alice::1220", "order-1")).toMatchObject({
      deduplicated: read,
    });
  });

  const first: Attempt = {
    partyId: "alice::1220",
    commandId: "order-1",
    operationId: "op-1",
    synchronizerId: SYNCHRONIZER,
    beginExclusive: 100,
    expiresAt: new Date(START).toISOString(),
    deduplicated: true,
  };
  const later = new Date(START + 60_000).toISOString();
  const found = () => attempts.find(first.partyId, first.commandId);

  it("saves again with the lower start and the later expiry, on the same synchronizer only", async () => {
    expect(await attempts.save(first)).toBe(true);
    await attempts.save({ ...first, beginExclusive: 150, expiresAt: later });
    expect(await found()).toEqual({ ...first, expiresAt: later });
    await attempts.save({ ...first, beginExclusive: 90 });
    const merged = { ...first, beginExclusive: 90, expiresAt: later };
    expect(await found()).toEqual(merged);
    expect(
      await attempts.save({ ...first, synchronizerId: "other::1220" }),
    ).toBe(false);
    expect(await found()).toEqual(merged);
  });

  it("saves over an open row only when the ledger deduplicates both", async () => {
    for (const [open, next] of [
      [true, false],
      [false, true],
      [false, false],
    ] as const) {
      await attempts.save({ ...first, deduplicated: open });
      expect(
        await attempts.save({ ...first, expiresAt: later, deduplicated: next }),
      ).toBe(false);
      expect(await found()).toEqual({ ...first, deduplicated: open });
      await attempts.remove(first);
    }
  });

  it("removes the row only when nobody saved it again since", async () => {
    await attempts.save(first);
    await attempts.save({ ...first, expiresAt: later });
    await attempts.remove(first);
    expect(await found()).toEqual({ ...first, expiresAt: later });
    await attempts.remove({ ...first, expiresAt: later });
    expect(await found()).toBeUndefined();
  });

  it("neither saves nor removes a row that executed", async () => {
    await attempts.save(first);
    await attempts.setExecuted(first, "update-1");
    expect(await attempts.save(first)).toBe(false);
    await attempts.remove(first);
    expect(await found()).toEqual({ ...first, updateId: "update-1" });
    expect(await attempts.open()).toEqual([]);
  });
});
