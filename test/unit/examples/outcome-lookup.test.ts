/**
 * The outcome-lookup example against the SDK's own server and a fake participant that deduplicates by publication time,
 * enforces `maxRecordTime`, can fall behind its synchronizer, prune, or be replaced. Every payment is `order-1`; each
 * test counts how often it executed.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  type Attempt,
  type AttemptStore,
  findOutcome,
  recordAttempt,
  recordPrepared,
  settleAttempt,
} from "../../../examples/outcome-lookup/attempts.js";
import { postgresAttempts } from "../../../examples/outcome-lookup/postgres.js";
import type { CantonPrivyPreparedOperation } from "../../../src/index.js";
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
    const format = body["updateFormat"] as Record<string, unknown>;
    const transactions =
      format["includeTransactions"] === undefined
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

/** `postgres.ts`'s table, in memory. */
class MemoryAttempts implements AttemptStore {
  readonly rows = new Map<string, Attempt>();
  async find(partyId: string, commandId: string) {
    return this.rows.get(partyId + commandId);
  }
  async save(attempt: Attempt) {
    const key = attempt.partyId + attempt.commandId;
    const row = this.rows.get(key);
    if (
      row !== undefined &&
      (row.updateId !== undefined ||
        row.synchronizerId !== attempt.synchronizerId)
    ) {
      throw new Error("not saved");
    }
    this.rows.set(key, {
      ...attempt,
      beginExclusive: Math.min(
        row?.beginExclusive ?? Infinity,
        attempt.beginExclusive,
      ),
      expiresAt:
        row !== undefined && row.expiresAt > attempt.expiresAt
          ? row.expiresAt
          : attempt.expiresAt,
    });
  }
  async setExecuted(attempt: Attempt, updateId: string) {
    this.rows.set(attempt.partyId + attempt.commandId, {
      ...attempt,
      updateId,
    });
  }
  async remove({ partyId, commandId, expiresAt }: Attempt) {
    const row = this.rows.get(partyId + commandId);
    if (row?.updateId === undefined && row?.expiresAt === expiresAt) {
      this.rows.delete(partyId + commandId);
    }
  }
}

let key: TestKey;
let participant: FakeParticipant;
let attempts: MemoryAttempts;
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
  attempts = new MemoryAttempts();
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
  for (const row of [...attempts.rows.values()]) {
    if (row.updateId !== undefined) continue;
    seen.push(
      await settleAttempt(participant.api, attempts, row).then(
        ({ status }) => status,
        () => "failed",
      ),
    );
  }
  return seen;
}

const row = () => [...attempts.rows.values()][0];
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
    message: "An earlier attempt may still go through. Try again in a minute.",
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
    expect(attempts.rows.size).toBe(0);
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

describe("a payment that executed", () => {
  it("is found after its answer was lost, and never signed again", async () => {
    participant.loseAnswer = true;
    expect(await pay()).toMatchObject(LOST);
    at(1);
    expect(await job()).toEqual(["executed"]);
    expect(row()).toMatchObject({ updateId: "update-1" });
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
    expect(row()).toMatchObject({ updateId: "update-1" });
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

  it("is not sent again when the participant pruned past its start", async () => {
    participant.loseAnswer = true;
    await pay();
    participant.prunedTo = 101;
    at(11);
    expect(await job()).toEqual(["failed"]);
    expect(await pay()).toMatchObject(NOT_RECORDED);
    expect(attempts.rows.size).toBe(1);
    expect(timesExecuted()).toBe(1);
  });

  it("is not sent again to another participant behind the same URL", async () => {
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
    synchronizerId: SYNCHRONIZER,
    beginExclusive: 100,
    expiresAt: new Date(START).toISOString(),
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
    expect(row()).toMatchObject({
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

  it("leaves every other answer of the route alone", async () => {
    expect(await post("prepare", {})).toMatchObject({
      error: { code: -32602 },
    });
    expect(attempts.rows.size).toBe(0);
  });

  it("rejects when the row cannot be saved, so a policy that calls it signs nothing", async () => {
    const { result } = await prepare();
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
    synchronizer_id: SYNCHRONIZER,
    begin_exclusive: "100",
    expires_at: new Date(START + 1),
    update_id: null,
  };

  it("reads a bigint string and a Date back as the attempt's types", async () => {
    const store = postgresAttempts({ query: async () => ({ rows: [values] }) });
    const expected: Attempt = {
      partyId: "alice::1220",
      commandId: "order-1",
      synchronizerId: SYNCHRONIZER,
      beginExclusive: 100,
      expiresAt: "2026-12-22T10:00:00.001Z",
    };
    expect(await store.find("alice::1220", "order-1")).toEqual(expected);
    expect(await store.open()).toEqual([expected]);
  });

  it("rejects a save that wrote no row", async () => {
    const store = postgresAttempts({ query: async () => ({ rows: [] }) });
    expect(await store.find("alice::1220", "order-1")).toBeUndefined();
    await expect(
      store.save({
        partyId: "alice::1220",
        commandId: "order-1",
        synchronizerId: SYNCHRONIZER,
        beginExclusive: 100,
        expiresAt: new Date(START).toISOString(),
      }),
    ).rejects.toThrow("executed");
  });
});
