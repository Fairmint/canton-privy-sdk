/**
 * The reference backend against a real participant (LocalNet in the opt-in CI job, or DevNet), for both wirings: the
 * server built exactly as server.ts builds it, driven through `server.call` (the RPC without HTTP; the policy applies)
 * by a caller whose Privy identity links a fresh local Ed25519 key, standing in for the user's Privy wallet. Per wiring:
 *
 * 0. the route refuses a GET and a write without a Privy identity (401), before the ledger;
 * 1. onboards an external party of a fresh key and hint (`prepareParty`, the topology multi-hash signed RAW by the local
 *    key, `allocateParty` → `created`), then sends the same signed allocation again (the participant's 400
 *    `INVALID_ARGUMENT`, its rewritten `EXTERNAL_PARTY_ALREADY_EXISTS`, confirmed by the party port's lookup →
 *    `already-existed`);
 * 2. finds the topology update that hosted the party (scripts/topology-update.ts, from the ledger end read before the
 *    allocation) and reads it back by id (`/v2/updates/update-by-id`);
 * 3. reads the party's connected synchronizers;
 * 4. taps CC to the party (`AmuletRules_DevNet_Tap` built by wallet-sdk, as the page's "Receive CC" step): `prepare`,
 *    the transaction hash signed RAW, `execute` (`executeAndWait` with a deduplication period), and reads the update
 *    back by id as the party;
 * 5. sends the same signed execute to a second server instance (its own replay store, the same secret): the ledger's
 *    command deduplication refuses it; then taps again through a server whose transport loses the execute's answer and
 *    retries (as a transport may), so the participant answers `DUPLICATE_COMMAND` and the ledger port finds the first
 *    copy in `/v2/commands/completions`: the same update id comes back, executed once;
 * 6. the non-CC example (examples/daml's Note, its DAR uploaded first): the policy refuses a Note owned by another
 *    party before the ledger, then the party creates a Note and exercises `Note_Edit` on it (each prepared, signed RAW
 *    and executed as in step 4), and the party's active notes show the edited text only. The note is read by its ID
 *    (`/v2/events/events-by-contract-id`, how the SDK reads the offer an organization answers) while it is active, after
 *    the edit archived it, and under an ID the ledger does not know.
 * 7. never pays twice (examples/outcome-lookup, a Note standing in for the payment): an execute whose answer was lost is
 *    found on the ledger and its payment refused after; two signed transactions of one command ID execute once; one that
 *    was never sent is `unknown` until a checkpoint passes its signed expiry, then `not-executed`, and is paid once.
 * 8. with `TYPED_COMMANDS=1` (after examples/daml/bindings/generate.sh): creates and edits a Note with commands built by
 *    Canton's generated TypeScript bindings, then by its generated Java bindings.
 *
 * It prints each step's ids and offsets (never a token or a key) and exits non-zero on any failure. A step the later
 * ones need stops the wiring's run; the others (1b, 2b, 5a, 5b, 6, 7, 8) are reported and the run goes on.
 *
 *   npm run smoke:localnet               # both wirings
 *   npm run smoke:localnet -- node-sdk   # one wiring
 */
import { execFileSync } from "node:child_process";
import { randomUUID, webcrypto } from "node:crypto";
import { argv, exit } from "node:process";
import { fileURLToPath } from "node:url";

import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  PROTOCOL_VERSION,
  type CantonPrivyPreparedOperation,
  type CantonPrivyRpcOps,
  type CantonPrivyRpcRequest,
  type CantonPrivySignedSubmission,
  type Cip103Account,
  type Cip103Command,
  type Cip103DisclosedContract,
} from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyServer,
  type CantonLedgerApi,
  type CantonPrivyServer,
} from "@fairmint/canton-privy-sdk/server";

import {
  type Attempt,
  AttemptRefused,
  type AttemptStore,
  recordAttempt,
  settleAttempt,
} from "../../outcome-lookup/attempts.js";
import { createCommandBuilder } from "../commands.js";
import {
  readReferenceEnv,
  type LedgerClientKind,
  type ReferenceEnv,
} from "../env.js";
import { ledgerApiFor } from "../ledger-clients.js";
import { referencePolicy, type ReferenceCaller } from "../policy.js";
import { noteDarUploaded, noteFilter, readActiveNotes } from "../notes.js";
import { createReferenceServer } from "../server.js";
import { noteCreateCommand, noteEditCommand } from "../src/note-commands.js";
import { findPartyTopologyUpdate, readLedgerEnd } from "./topology-update.js";

const WIRINGS: readonly LedgerClientKind[] = ["wallet-sdk", "node-sdk"];
/** CC per tap: well under the policy's MAX_TAP_AMOUNT default. */
const TAP_AMOUNT = "10";

function fail(message: string): never {
  throw new Error(message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * What failed, for the log: an error's message, or the `message` (or Canton `code` and `cause`) of what a client
 * rejected with (wallet-sdk rejects with plain objects). Never the whole object, which may hold a request and its headers.
 */
function describe(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (isRecord(error) && typeof error["message"] === "string") {
    return error["message"];
  }
  // A Canton error body (JsCantonError), as DA's LedgerProvider rejects with it.
  if (isRecord(error) && typeof error["code"] === "string") {
    return `${error["code"]}${typeof error["cause"] === "string" ? `: ${error["cause"]}` : ""}`;
  }
  return "failed (no message)";
}

/** Polls `attempt` until it answers a value (not undefined), at most `timeoutMs`. */
async function poll<T>(
  what: string,
  attempt: () => Promise<T | undefined>,
  timeoutMs = 90_000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown;
  for (;;) {
    try {
      const value = await attempt();
      if (value !== undefined) return value;
    } catch (error) {
      last = error;
    }
    if (Date.now() > deadline) {
      fail(
        `${what}: timed out${last !== undefined ? ` (${describe(last)})` : ""}.`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, 2_000));
  }
}

/** A fresh Ed25519 key, held in this process only: the stand-in for the user's Privy `canton` wallet. */
async function createLocalKey() {
  const pair = (await webcrypto.subtle.generateKey({ name: "Ed25519" }, false, [
    "sign",
    "verify",
  ])) as unknown as CryptoKeyPair;
  const raw = new Uint8Array(
    await webcrypto.subtle.exportKey("raw", pair.publicKey),
  );
  const publicKeyDer = Buffer.from(raw).toString("base64");
  return {
    publicKeyDer,
    fingerprint: fingerprintEd25519PublicKey(raw),
    /** The RAW Ed25519 signature over the prepared operation's payload (the hash or multi-hash bytes). */
    sign: async (
      operation: CantonPrivyPreparedOperation,
    ): Promise<CantonPrivySignedSubmission> => ({
      operationId: operation.operationId,
      requestId: operation.requestId,
      bindingToken: operation.bindingToken,
      publicKeyDer,
      signatureBase64: Buffer.from(
        await webcrypto.subtle.sign(
          { name: "Ed25519" },
          pair.privateKey,
          Buffer.from(operation.payloadHex, "hex"),
        ),
      ).toString("base64"),
    }),
  };
}

class RpcError extends Error {
  constructor(
    op: string,
    readonly status: number,
    readonly error: { code: number; message: string; data?: unknown },
  ) {
    // The server's message and data are what a browser is sent: no token, signature or secret.
    const data = isRecord(error.data) ? error.data : {};
    const detail = [
      "category",
      "backendCode",
      "reason",
      "cantonErrorId",
      "status",
      "submitted",
    ]
      .filter((name) => data[name] !== undefined)
      .map((name) => `${name} ${String(data[name])}`)
      .join(", ");
    super(
      `${op} answered ${String(status)} ${String(error.code)}: ${error.message}${detail ? ` (${detail})` : ""}`,
    );
    this.name = "RpcError";
  }
}

/** One RPC through `server.call`: the result, or an RpcError with the server's code, message and data. */
async function rpc<K extends keyof CantonPrivyRpcOps>(
  server: CantonPrivyServer<ReferenceCaller>,
  caller: ReferenceCaller,
  op: K,
  account: Cip103Account,
  params: CantonPrivyRpcOps[K]["params"],
): Promise<CantonPrivyRpcOps[K]["result"]> {
  const response = await server.call(
    {
      protocol: "canton-privy-rpc",
      version: PROTOCOL_VERSION,
      op,
      account,
      params,
    } as CantonPrivyRpcRequest,
    caller,
  );
  if ("error" in response.body) {
    throw new RpcError(op, response.status, response.body.error);
  }
  return response.body.result as CantonPrivyRpcOps[K]["result"];
}

/** A read through the wiring's own transport. */
function read(
  ledgerApi: CantonLedgerApi,
  requestMethod: "get" | "post",
  resource: string,
  extra: { body?: unknown; query?: Record<string, string> } = {},
): Promise<unknown> {
  return ledgerApi.request(
    { method: "ledgerApi", params: { requestMethod, resource, ...extra } },
    { semantics: "read" },
  );
}

/** The Canton error ID of a failed read, wherever the wiring's client puts the participant's error body. */
function cantonErrorCode(error: unknown): string | undefined {
  if (!isRecord(error)) return undefined;
  for (const body of [error, error["context"], error["response"]]) {
    if (body instanceof Error || !isRecord(body)) continue;
    if (typeof body["code"] === "string") return body["code"];
  }
  return cantonErrorCode(error["cause"]);
}

/**
 * A note by its contract ID, as the SDK reads the offer an organization accepts or rejects: `active` with a create event
 * alone, `archived` with an archive event too, `unknown` when the participant answers `CONTRACT_EVENTS_NOT_FOUND`.
 */
async function noteById(
  ledgerApi: CantonLedgerApi,
  partyId: string,
  contractId: string,
): Promise<"active" | "archived" | "unknown"> {
  let answer: unknown;
  try {
    answer = await read(ledgerApi, "post", "/v2/events/events-by-contract-id", {
      body: { contractId, eventFormat: noteFilter(partyId) },
    });
  } catch (error) {
    if (cantonErrorCode(error) === "CONTRACT_EVENTS_NOT_FOUND") {
      return "unknown";
    }
    throw error;
  }
  const idOf = (side: string, event: string) => {
    const value = isRecord(answer) ? answer[side] : undefined;
    const found = isRecord(value) ? value[event] : undefined;
    return isRecord(found) ? found["contractId"] : undefined;
  };
  if (idOf("created", "createdEvent") !== contractId) {
    fail(`the events of ${contractId} do not hold its create event.`);
  }
  const archived = idOf("archived", "archivedEvent");
  if (archived === undefined) return "active";
  if (archived !== contractId) {
    fail(`the events of ${contractId} hold another contract's archive.`);
  }
  return "archived";
}

/**
 * The wiring's transport, except that each `executeAndWait` answer is dropped and the execute sent again, as a
 * transport that lost the answer and retried would. `firstAnswers` keeps what the participant answered the first copy.
 */
function losingExecuteAnswers(inner: CantonLedgerApi): {
  readonly ledgerApi: CantonLedgerApi;
  readonly firstAnswers: unknown[];
} {
  const firstAnswers: unknown[] = [];
  return {
    firstAnswers,
    ledgerApi: {
      async request(args, options) {
        if (
          args.params.resource !== "/v2/interactive-submission/executeAndWait"
        ) {
          return inner.request(args, options);
        }
        firstAnswers.push(await inner.request(args, options));
        return inner.request(args, options);
      },
    },
  };
}

/** The wiring's transport, except that the participant's answer to each `executeAndWait` never arrives. */
function droppingExecuteAnswers(inner: CantonLedgerApi): CantonLedgerApi {
  return {
    async request(args, options) {
      const answer = await inner.request(args, options);
      if (
        args.params.resource === "/v2/interactive-submission/executeAndWait"
      ) {
        throw new Error("socket hang up");
      }
      return answer;
    },
  };
}

/** The outcome-lookup example's rows, in memory: one per command ID (this run has one party per wiring). */
function memoryAttempts(): AttemptStore {
  const rows = new Map<string, Attempt>();
  return {
    find: async (_partyId, commandId) => rows.get(commandId),
    save: async (attempt) => {
      const open = rows.get(attempt.commandId);
      if (
        open !== undefined &&
        (open.updateId !== undefined ||
          open.synchronizerId !== attempt.synchronizerId ||
          !open.deduplicated ||
          !attempt.deduplicated)
      ) {
        return false;
      }
      rows.set(attempt.commandId, {
        ...attempt,
        beginExclusive: Math.min(
          attempt.beginExclusive,
          open?.beginExclusive ?? Infinity,
        ),
        expiresAt:
          open !== undefined && open.expiresAt > attempt.expiresAt
            ? open.expiresAt
            : attempt.expiresAt,
      });
      return true;
    },
    setExecuted: async (attempt, updateId) => {
      rows.set(attempt.commandId, { ...attempt, updateId });
    },
    remove: async (attempt) => {
      rows.delete(attempt.commandId);
    },
  };
}

/** A Note command as examples/daml/bindings prints it, built by the generated `typescript` or `java` bindings. */
function typedCommand(language: string, ...args: string[]): Cip103Command {
  const script = fileURLToPath(
    new URL("../../daml/bindings/print.sh", import.meta.url),
  );
  return JSON.parse(
    execFileSync(script, [language, ...args], { encoding: "utf8" }),
  ) as Cip103Command;
}

/** server.ts's `createCantonPrivyServer` options over another transport (steps 5 and 7), or with another `ttlMs`. */
function referenceServerOver(
  env: ReferenceEnv,
  ledgerApi: CantonLedgerApi,
  ttlMs?: number,
): Promise<CantonPrivyServer<ReferenceCaller>> {
  return createCantonPrivyServer<ReferenceCaller>({
    ledgerApi,
    userId: env.userId,
    identityProviderId: env.identityProviderId,
    ...(env.synchronizerId !== undefined
      ? { synchronizerId: env.synchronizerId }
      : {}),
    audience: env.audience,
    networkId: env.networkId,
    secret: env.bindingSecret,
    ...(ttlMs !== undefined ? { ttlMs } : {}),
    policy: referencePolicy(env),
  });
}

/** The transaction `updateId` as `partyId` sees it (`/v2/updates/update-by-id`), or a failure. */
async function readTransaction(
  ledgerApi: CantonLedgerApi,
  updateId: string,
  partyId: string,
): Promise<{ offset: unknown }> {
  const answer = await read(ledgerApi, "post", "/v2/updates/update-by-id", {
    body: {
      updateId,
      updateFormat: {
        includeTransactions: {
          eventFormat: {
            filtersByParty: { [partyId]: { cumulative: [] } },
            verbose: false,
          },
          transactionShape: "TRANSACTION_SHAPE_LEDGER_EFFECTS",
        },
      },
    },
  });
  const update = isRecord(answer) ? answer["update"] : undefined;
  const transaction =
    isRecord(update) && isRecord(update["Transaction"])
      ? update["Transaction"]["value"]
      : undefined;
  if (!isRecord(transaction) || transaction["updateId"] !== updateId) {
    fail(`update ${updateId} is not a transaction ${partyId} sees.`);
  }
  return { offset: transaction["offset"] };
}

/**
 * One wiring's run. A failed step that later steps need throws; a failed step they do not need (the repeated
 * allocation, the read-back by id, the duplicate executes) is recorded and the run goes on, so one run reports every
 * finding. Answers the recorded failures.
 */
async function smoke(wiring: LedgerClientKind): Promise<string[]> {
  const log = (line: string) => console.log(`${wiring}: ${line}`);
  const problems: string[] = [];
  const check = async (step: string, run: () => Promise<void>) => {
    try {
      await run();
    } catch (error) {
      const message = describe(error);
      problems.push(`${step}: ${message}`);
      console.error(`${wiring}: ${step} FAILED: ${message}`);
    }
  };
  const env: ReferenceEnv = { ...readReferenceEnv(), ledgerClient: wiring };
  const ledgerApi = ledgerApiFor(env, wiring);
  const server = await createReferenceServer(env);

  // 0. Deny by default: without a Privy identity token both the GET and a write are refused before the ledger.
  const route = "http://localhost/api/canton";
  const info = await server.handle(new Request(route));
  if (info.status !== 401) {
    fail(
      `GET /api/canton without a Privy identity answered ${String(info.status)}, not 401.`,
    );
  }
  const unauthenticated = await server.handle(
    new Request(route, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "listParties" }),
    }),
  );
  if (unauthenticated.status !== 401) {
    fail(
      `a write without a Privy identity answered ${String(unauthenticated.status)}, not 401.`,
    );
  }
  log("0 unauthenticated GET and write refused (401).");

  // 1. A fresh key and hint per wiring and run, so the first allocation is always `created`.
  const key = await createLocalKey();
  const partyHint = `smoke-${wiring}-${Date.now().toString(36)}-${randomUUID().slice(0, 8)}`;
  const partyId = `${partyHint}::${key.fingerprint}`;
  const account: Cip103Account = { partyId, publicKeyDer: key.publicKeyDer };
  // The verified Privy identity the reference policy reads: one linked Privy `canton` wallet, this key.
  const caller: ReferenceCaller = {
    subject: `localnet-smoke-${wiring}`,
    identity: {
      linked_accounts: [
        {
          type: "wallet",
          chain_type: "canton",
          wallet_client_type: "privy",
          address: key.fingerprint,
        },
      ],
    },
  };
  const ledgerEndBefore = await readLedgerEnd(ledgerApi);
  const topology = await rpc(server, caller, "prepareParty", account, {
    requestId: randomUUID(),
    partyHint,
  });
  if (
    topology.partyId !== partyId ||
    topology.purpose !== "external-party-topology"
  ) {
    fail("prepareParty prepared another party or purpose.");
  }
  const signedTopology = await key.sign(topology);
  const created = await rpc(
    server,
    caller,
    "allocateParty",
    account,
    signedTopology,
  );
  if (created.outcome !== "created" || created.partyId !== partyId) {
    fail(`the first allocation answered ${created.outcome}, not created.`);
  }
  log(`1 party ${partyId} allocated: created.`);
  await check("1b repeated allocation", async () => {
    const again = await rpc(
      server,
      caller,
      "allocateParty",
      account,
      signedTopology,
    );
    if (again.outcome !== "already-existed" || again.partyId !== partyId) {
      fail(`answered ${again.outcome}, not already-existed.`);
    }
    log("1b the same signed allocation again: already-existed.");
  });

  // 2. The allocation's update: the topology transaction that hosted the party, then read back by its id.
  // A bounded lookup is final (another full scan would stop at the same bound): poll returns it, and the step fails
  // at once instead of retrying until the timeout.
  const lookup = await poll("the party's topology update", async () => {
    const found = await findPartyTopologyUpdate(ledgerApi, {
      partyId,
      beginExclusive: ledgerEndBefore,
    });
    return found.status === "not-found" ? undefined : found;
  });
  if (lookup.status === "bounded") {
    fail(`the topology lookup stopped at offset ${String(lookup.scannedTo)}.`);
  }
  const hosting = lookup;
  log(
    `2 allocation update ${hosting.updateId} at offset ${String(hosting.offset)} (${hosting.event}, participant ${hosting.participantId ?? "unnamed"}, after ledger end ${String(ledgerEndBefore)}).`,
  );
  await check("2b allocation update read back by id", async () => {
    const byId = await read(ledgerApi, "post", "/v2/updates/update-by-id", {
      body: {
        updateId: hosting.updateId,
        updateFormat: {
          includeTopologyEvents: {
            includeParticipantAuthorizationEvents: { parties: [partyId] },
          },
        },
      },
    });
    const byIdUpdate = isRecord(byId) ? byId["update"] : undefined;
    const byIdTopology =
      isRecord(byIdUpdate) && isRecord(byIdUpdate["TopologyTransaction"])
        ? byIdUpdate["TopologyTransaction"]["value"]
        : undefined;
    if (
      !isRecord(byIdTopology) ||
      byIdTopology["updateId"] !== hosting.updateId ||
      byIdTopology["offset"] !== hosting.offset
    ) {
      fail(`update-by-id does not answer the topology update.`);
    }
    log("2b update-by-id answers the same topology transaction.");
  });

  // 3. The party's connected synchronizers.
  const synchronizers = await poll(
    "the party's connected synchronizers",
    async () => {
      const answer = await read(
        ledgerApi,
        "get",
        "/v2/state/connected-synchronizers",
        { query: { party: partyId } },
      );
      const list =
        isRecord(answer) && Array.isArray(answer["connectedSynchronizers"])
          ? (answer["connectedSynchronizers"] as unknown[])
          : [];
      const ids = list.flatMap((entry) =>
        isRecord(entry) && typeof entry["synchronizerId"] === "string"
          ? [entry["synchronizerId"]]
          : [],
      );
      return ids.length > 0 ? ids : undefined;
    },
  );
  log(`3 connected synchronizers: ${synchronizers.join(", ")}.`);

  // 4. One real command, signed RAW by the local key: the page's "Receive CC" tap, through prepare and execute.
  const builder = createCommandBuilder(env);
  const tap = async (target: CantonPrivyServer<ReferenceCaller>) => {
    const built = await builder.tap(partyId, TAP_AMOUNT);
    const prepared = await rpc(target, caller, "prepare", account, {
      commandId: randomUUID(),
      // wallet-sdk's command and disclosed contracts, as the page hands them to its provider.
      commands: built.commands as unknown as readonly Cip103Command[],
      disclosedContracts:
        built.disclosedContracts as unknown as readonly Cip103DisclosedContract[],
    });
    return { prepared, signed: await key.sign(prepared) };
  };
  const first = await tap(server);
  const executed = await rpc(server, caller, "execute", account, first.signed);
  const seen = await readTransaction(ledgerApi, executed.updateId, partyId);
  log(
    `4 tap ${executed.commandId} executed: update ${executed.updateId}, completion offset ${String(executed.completionOffset)} (read back at offset ${String(seen.offset)}).`,
  );

  // 5a. Another instance (its own replay store, the same secret) gets the same signed execute: the ledger refuses it.
  await check("5a same execute on another instance", async () => {
    const otherInstance = await createReferenceServer(env);
    try {
      const replayed = await rpc(
        otherInstance,
        caller,
        "execute",
        account,
        first.signed,
      );
      fail(
        `a second instance executed the same submission again (update ${replayed.updateId}).`,
      );
    } catch (error) {
      if (!(error instanceof RpcError)) throw error;
      const data = isRecord(error.error.data) ? error.error.data : {};
      // `duplicate` is the ledger's answer (the participant deduplicated the command), not a refusal before the ledger.
      if (data["category"] !== "duplicate") {
        fail(
          `a second instance's execute was refused, but not as a duplicate: ${error.message}`,
        );
      }
      log(
        `5a the same execute on another instance refused by the ledger's deduplication: ${String(error.error.code)} ${String(data["cantonErrorId"] ?? "")}.`,
      );
    }
  });

  // 5b. A transport that loses the execute's answer and retries: the participant answers DUPLICATE_COMMAND and the
  // ledger port finds the first copy's completion, so the caller gets the update that ran, once.
  await check("5b lost execute answer, retried", async () => {
    const losing = losingExecuteAnswers(ledgerApi);
    const retrying = await referenceServerOver(env, losing.ledgerApi);
    const second = await tap(retrying);
    const recovered = await rpc(
      retrying,
      caller,
      "execute",
      account,
      second.signed,
    );
    const firstAnswer = losing.firstAnswers[0];
    if (
      losing.firstAnswers.length !== 1 ||
      !isRecord(firstAnswer) ||
      firstAnswer["updateId"] !== recovered.updateId ||
      firstAnswer["completionOffset"] !== recovered.completionOffset
    ) {
      fail("the duplicate execute did not answer the first copy's update.");
    }
    log(
      `5b lost answer retried: DUPLICATE_COMMAND resolved from completions to update ${recovered.updateId} at offset ${String(recovered.completionOffset)}.`,
    );
  });

  const submitNote = async (command: Cip103Command) => {
    const prepared = await rpc(server, caller, "prepare", account, {
      commandId: randomUUID(),
      commands: [command],
      disclosedContracts: [],
    });
    return rpc(server, caller, "execute", account, await key.sign(prepared));
  };

  // 6. The non-CC example: a Note created by the party, then Note_Edit on it, both signed RAW by the local key.
  await check("6 Note create and Note_Edit", async () => {
    if (!(await noteDarUploaded(ledgerApi))) {
      fail(
        "the participant does not list the canton-privy-note package: upload its DAR first (npm run note:upload, README.md).",
      );
    }
    // The policy's own-party check, before the ledger: a Note owned by another party is never prepared. The command
    // differs from the create below only in its owner, so a plain policy denial (category not-allowed, no backendCode:
    // allowChoices denies with no code, and DISCLOSED_CONTRACT_REFUSED carries one) is the owner rule's.
    try {
      await rpc(server, caller, "prepare", account, {
        commandId: randomUUID(),
        commands: [noteCreateCommand(`other::${key.fingerprint}`, "x")],
        disclosedContracts: [],
      });
      fail("the policy prepared a Note owned by another party.");
    } catch (error) {
      if (!(error instanceof RpcError)) throw error;
      const data = isRecord(error.error.data) ? error.error.data : {};
      if (
        data["category"] !== "not-allowed" ||
        data["backendCode"] !== undefined ||
        error.error.message !== "Command not allowed."
      ) {
        fail(
          `a Note owned by another party was refused, but not by the policy: ${error.message}`,
        );
      }
    }
    const text = `smoke note ${randomUUID().slice(0, 8)}`;
    const createdNote = await submitNote(noteCreateCommand(partyId, text));
    await readTransaction(ledgerApi, createdNote.updateId, partyId);
    const before = await readActiveNotes(ledgerApi, partyId);
    const note = before.notes.find((active) => active.text === text);
    if (note === undefined) fail("the created note is not active.");
    const byId = async (contractId: string, expected: string) => {
      const found = await noteById(ledgerApi, partyId, contractId);
      if (found !== expected) {
        fail(`the note ${contractId} read by its ID is ${found}.`);
      }
    };
    await byId(note.contractId, "active");
    // The same ID with its last byte changed: well formed, and no contract's.
    const lastByte = note.contractId.endsWith("00") ? "01" : "00";
    await byId(`${note.contractId.slice(0, -2)}${lastByte}`, "unknown");
    const newText = `${text} (edited)`;
    const edited = await submitNote(noteEditCommand(note.contractId, newText));
    await readTransaction(ledgerApi, edited.updateId, partyId);
    const { notes: after } = await readActiveNotes(ledgerApi, partyId);
    if (
      after.some((active) => active.contractId === note.contractId) ||
      !after.some((active) => active.text === newText)
    ) {
      fail(
        "after Note_Edit the party's notes do not show the edited note only.",
      );
    }
    await byId(note.contractId, "archived");
    log(
      `6 Note created (update ${createdNote.updateId}) and edited with Note_Edit (update ${edited.updateId}).`,
    );
  });

  // 7. The outcome-lookup example on a real ledger: a Note stands in for the payment, and its text counts the payments.
  const attempts = memoryAttempts();
  const preparePayment = async (
    target: CantonPrivyServer<ReferenceCaller>,
    commandId: string,
  ) => {
    const prepared = await rpc(target, caller, "prepare", account, {
      commandId,
      commands: [noteCreateCommand(partyId, commandId)],
      disclosedContracts: [],
    });
    await recordAttempt(ledgerApi, attempts, prepared);
    return key.sign(prepared);
  };
  const settle = async (commandId: string) => {
    const open = await attempts.find(partyId, commandId);
    if (open === undefined) fail("the payment has no row.");
    return settleAttempt(ledgerApi, attempts, open);
  };
  const paidOnce = async (commandId: string) => {
    const { notes, truncated } = await readActiveNotes(ledgerApi, partyId);
    const paid = notes.filter(({ text }) => text === commandId).length;
    if (truncated || paid !== 1) fail(`paid ${String(paid)} times, not once.`);
  };
  /** The next transaction of a payment that was made is refused before anyone signs it. */
  const refusedAsPaid = async (commandId: string) => {
    try {
      await preparePayment(server, commandId);
    } catch (error) {
      if (
        error instanceof AttemptRefused &&
        error.message === "This payment was already made."
      ) {
        return;
      }
      throw error;
    }
    fail("a payment that was made may be signed again.");
  };

  await check("7a lost execute answer, looked up", async () => {
    const commandId = randomUUID();
    const losing = await referenceServerOver(
      env,
      droppingExecuteAnswers(ledgerApi),
    );
    const signed = await preparePayment(losing, commandId);
    try {
      await rpc(losing, caller, "execute", account, signed);
      fail("an execute whose answer was lost answered a result.");
    } catch (error) {
      if (!(error instanceof RpcError)) throw error;
      if (error.error.code !== -32002) {
        fail(`a lost answer is not an unknown outcome: ${error.message}`);
      }
    }
    const outcome = await settle(commandId);
    if (outcome.status !== "executed") {
      fail(`the lookup answered ${outcome.status}, not executed.`);
    }
    await readTransaction(ledgerApi, outcome.updateId, partyId);
    await refusedAsPaid(commandId);
    await paidOnce(commandId);
    log(
      `7a lost answer (-32002) found as update ${outcome.updateId}; a second payment refused.`,
    );
  });

  await check("7b two signed transactions of one payment", async () => {
    const commandId = randomUUID();
    const signed = [
      await preparePayment(server, commandId),
      await preparePayment(server, commandId),
    ] as const;
    const paid = await rpc(server, caller, "execute", account, signed[0]);
    try {
      await rpc(server, caller, "execute", account, signed[1]);
      fail("the ledger executed both.");
    } catch (error) {
      if (!(error instanceof RpcError)) throw error;
      const data = isRecord(error.error.data) ? error.error.data : {};
      if (data["category"] !== "duplicate") {
        fail(
          `the second was refused, but not as a duplicate: ${error.message}`,
        );
      }
    }
    const outcome = await settle(commandId);
    if (outcome.status !== "executed" || outcome.updateId !== paid.updateId) {
      fail("the lookup does not answer the update that executed.");
    }
    await paidOnce(commandId);
    log(`7b two signed, one executed (update ${paid.updateId}).`);
  });

  await check("7c a payment that was never sent", async () => {
    const commandId = randomUUID();
    const brief = await referenceServerOver(env, ledgerApi, 20_000);
    await preparePayment(brief, commandId);
    const { expiresAt } = (await attempts.find(partyId, commandId))!;
    const early = await settle(commandId);
    if (early.status !== "unknown") {
      fail(`before the expiry the lookup answered ${early.status}.`);
    }
    // Final only when a checkpoint's record time is past the expiry. Other traffic moves an idle LocalNet on.
    await new Promise((resolve) =>
      setTimeout(resolve, Date.parse(expiresAt) - Date.now() + 1_000),
    );
    await poll(
      "the ledger's final answer",
      async () => {
        const traffic = await rpc(server, caller, "prepare", account, {
          commandId: randomUUID(),
          commands: [noteCreateCommand(partyId, "traffic")],
          disclosedContracts: [],
        });
        await rpc(server, caller, "execute", account, await key.sign(traffic));
        const outcome = await settle(commandId);
        if (outcome.status === "executed")
          fail("a payment never sent executed.");
        return outcome.status === "not-executed" ? true : undefined;
      },
      180_000,
    );
    const waited = Math.round((Date.now() - Date.parse(expiresAt)) / 1_000);
    const again = await preparePayment(server, commandId);
    await rpc(server, caller, "execute", account, again);
    await refusedAsPaid(commandId);
    await paidOnce(commandId);
    log(
      `7c never sent: unknown before its expiry, not-executed ${String(waited)} s after it, then paid once.`,
    );
  });

  // 8. The same commands, built by the bindings Canton's code generators make from the DAR.
  for (const language of process.env["TYPED_COMMANDS"] === "1"
    ? ["typescript", "java"]
    : []) {
    await check(`8 generated ${language} bindings`, async () => {
      const text = `${language} ${randomUUID().slice(0, 8)}`;
      const created = await submitNote(
        typedCommand(language, "create", partyId, text),
      );
      const { notes } = await readActiveNotes(ledgerApi, partyId);
      const note = notes.find((active) => active.text === text);
      if (note === undefined) fail("the created note is not active.");
      const edited = await submitNote(
        typedCommand(language, "edit", note.contractId, `${text} (edited)`),
      );
      const { notes: after } = await readActiveNotes(ledgerApi, partyId);
      if (!after.some((active) => active.text === `${text} (edited)`)) {
        fail("the edited note is not active.");
      }
      log(
        `8 ${language} bindings: Note created (update ${created.updateId}) and edited (update ${edited.updateId}).`,
      );
    });
  }
  return problems;
}

const only = WIRINGS.filter(
  (wiring) => argv[2] === undefined || argv[2] === wiring,
);
if (only.length === 0) {
  console.error("usage: localnet-smoke.ts [wallet-sdk|node-sdk]");
  exit(2);
}
let failed = false;
for (const wiring of only) {
  try {
    const problems = await smoke(wiring);
    if (problems.length > 0) {
      failed = true;
      console.error(
        `${wiring}: ${String(problems.length)} step(s) failed: ${problems.join("; ")}`,
      );
    } else {
      console.log(`${wiring}: every step passed.`);
    }
  } catch (error) {
    failed = true;
    console.error(`${wiring}: FAILED: ${describe(error)}`);
  }
}
exit(failed ? 1 : 0);
