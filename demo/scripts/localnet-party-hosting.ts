/**
 * The `partyHosting` check, on a Canton LocalNet: one external party on two real participants, through the SDK's server.
 *
 *   1. The user's key signs the topology once. It names both hosts, so the first participant alone cannot create the
 *      party: the server answers "outcome unknown" with `partyPending`.
 *   2. The same party, signed and sent again while it waits, gets the same answer.
 *   3. The second host submits the `signedTopology` the allocate hook received, with its own token, as its operator would.
 *   4. The party exists: the server finds it, and nothing is signed.
 *   5. The party, with a confirmation threshold of 2, executes a transaction: both hosts confirmed it.
 *
 * No Privy and no secrets: a local Ed25519 key signs in place of the user's wallet, and the ledger tokens are LocalNet's
 * shared-secret ones. It reads LEDGER_API_URL (the server's participant), SECOND_LEDGER_API_URL (the other host),
 * LEDGER_USER_ID, LEDGER_AUDIENCE and LEDGER_SHARED_SECRET, with LocalNet's defaults. Exit 0: every step passed; 1: not.
 *
 * Run: `npm --prefix demo run localnet:party-hosting` (CONTRIBUTING.md, Live checks).
 */
import { randomUUID, webcrypto } from "node:crypto";
import { env, exit } from "node:process";

import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  PROTOCOL_VERSION,
  type CantonPrivyPreparedOperation,
  type CantonPrivyRpcOps,
  type CantonPrivyRpcRequest,
  type Cip103Account,
} from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  createLedgerApiFetch,
  type CantonLedgerApi,
  type CantonPrivySignedPartyTopology,
} from "@fairmint/canton-privy-sdk/server";

import { localnetLedgerToken, readRecordTimeSettings } from "./recordTime.js";

const settings = readRecordTimeSettings(env);
const SECOND_URL = env["SECOND_LEDGER_API_URL"] ?? "http://localhost:2975";
/** A contract the party alone signs, in Splice's utility package on LocalNet. */
const TEMPLATE =
  "#splice-util-token-standard-wallet:Splice.Util.Token.Wallet.MergeDelegation:BatchMergeUtility";

const log = (line: string): void => {
  console.log(`${new Date().toISOString()} ${line}`);
};
function check(ok: boolean, what: string, saw: unknown): asserts ok {
  if (!ok) throw new Error(`${what}; saw ${JSON.stringify(saw)}`);
}

const participantAt = (url: string): CantonLedgerApi =>
  createLedgerApiFetch({
    url,
    token: async () =>
      localnetLedgerToken(settings, Math.floor(Date.now() / 1000)),
  });

async function participantUid(ledgerApi: CantonLedgerApi): Promise<string> {
  const answer = (await ledgerApi.request(
    {
      method: "ledgerApi",
      params: { requestMethod: "get", resource: "/v2/parties/participant-id" },
    },
    { semantics: "read" },
  )) as { readonly participantId?: unknown };
  const uid = answer.participantId;
  if (typeof uid !== "string") throw new Error("No participant ID.");
  return uid.replace(/^PAR::/u, "");
}

async function main(): Promise<void> {
  const [own, second] = [
    participantAt(settings.ledgerApiUrl),
    participantAt(SECOND_URL),
  ];
  const [ownUid, secondUid] = await Promise.all([
    participantUid(own),
    participantUid(second),
  ]);
  check(ownUid !== secondUid, "two different participants", ownUid);

  const pair = (await webcrypto.subtle.generateKey({ name: "Ed25519" }, false, [
    "sign",
    "verify",
  ])) as unknown as CryptoKeyPair;
  const raw = new Uint8Array(
    await webcrypto.subtle.exportKey("raw", pair.publicKey),
  );
  const publicKeyDer = Buffer.from(raw).toString("base64");
  const partyHint = `hosting-${Date.now().toString(36)}`;
  const partyId = `${partyHint}::${fingerprintEd25519PublicKey(raw)}`;
  const account: Cip103Account = { partyId, publicKeyDer };

  let signatures = 0;
  const topologies: CantonPrivySignedPartyTopology[] = [];
  const allocated: string[] = [];
  const server = await createCantonPrivyServer<string>({
    ledgerApi: own,
    userId: settings.ledgerUserId,
    audience: "canton-privy-sdk:localnet-party-hosting",
    networkId: "canton:localnet",
    secret: webcrypto.getRandomValues(new Uint8Array(32)),
    replayStore: createInMemoryCantonPrivyReplayStore(),
    partyHosting: {
      participants: [
        { participantUid: ownUid, permission: "CONFIRMATION" },
        { participantUid: secondUid, permission: "CONFIRMATION" },
      ],
      confirmationThreshold: 2,
    },
    policy: {
      writes: () => true,
      account: async (_auth, claimed) =>
        // The server already checked that the claimed key is the party's.
        claimed.partyId === partyId ? claimed : null,
      commands: { check: async () => ({ allow: true }) },
      party: {
        allow: () => true,
        allocate: async ({ allocate }) => {
          const allocation = await allocate();
          if (allocation.outcome === "pending") {
            topologies.push(allocation.signedTopology);
          }
        },
        onAllocated: async ({ outcome }) => {
          allocated.push(outcome);
        },
      },
    },
  });

  type Answer<T> =
    | { readonly result: T }
    | {
        readonly error: {
          readonly code: number;
          readonly message: string;
          readonly data?: unknown;
        };
      };
  const call = async <K extends keyof CantonPrivyRpcOps>(
    op: K,
    params: CantonPrivyRpcOps[K]["params"],
  ) =>
    (
      await server.call(
        {
          protocol: "canton-privy-rpc",
          version: PROTOCOL_VERSION,
          op,
          account,
          params,
        } as CantonPrivyRpcRequest,
        "user",
      )
    ).body as Answer<CantonPrivyRpcOps[K]["result"]>;
  const must = <T>(what: string, answer: Answer<T>): T => {
    if ("error" in answer) {
      throw new Error(`${what}: ${JSON.stringify(answer.error)}`);
    }
    return answer.result;
  };
  const sign = async (operation: CantonPrivyPreparedOperation) => {
    signatures += 1;
    return {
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
    };
  };

  const allocateOnce = async () => {
    const operation = must(
      "prepareParty",
      await call("prepareParty", { requestId: randomUUID(), partyHint }),
    );
    return call("allocateParty", await sign(operation));
  };
  const pending = (answer: Awaited<ReturnType<typeof allocateOnce>>) =>
    "error" in answer &&
    answer.error.code === -32002 &&
    (answer.error.data as { readonly partyPending?: unknown } | undefined)
      ?.partyPending === true;

  const first = await allocateOnce();
  check(pending(first), "1. the party waits for its second host", first);
  log("1. signed once; the first participant alone answers partyPending");

  const again = await allocateOnce();
  check(pending(again), "2. the party still waits after a repeat", again);
  log("2. signed and sent again while it waits: partyPending again");
  check(allocated.length === 0, "onAllocated has not run", allocated);

  const topology = topologies[0];
  check(topology !== undefined, "the hook received signedTopology", topologies);
  await second.request(
    {
      method: "ledgerApi",
      params: {
        requestMethod: "post",
        resource: "/v2/parties/external/allocate",
        body: {
          synchronizer: topology.synchronizerId,
          identityProviderId: "",
          onboardingTransactions: topology.topologyTransactions.map(
            (transaction) => ({ transaction }),
          ),
          multiHashSignatures: [
            {
              format: "SIGNATURE_FORMAT_RAW",
              signature: topology.signatureBase64,
              signedBy: topology.publicKeyFingerprint,
              signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
            },
          ],
        },
      },
    },
    { semantics: "mutation" },
  );
  log("3. the second host submitted the same signed topology");

  const signedBefore = signatures;
  const deadline = Date.now() + 90_000;
  for (;;) {
    const found = must("findParty", await call("findParty", { partyHint }));
    if (found.exists) break;
    check(Date.now() < deadline, "4. the party exists within 90 s", found);
    await new Promise((resolve) => setTimeout(resolve, 2_000));
  }
  check(signatures === signedBefore, "4. nothing signed again", signatures);
  check(
    allocated.join() === "recovered",
    "4. onAllocated ran once, recovered",
    allocated,
  );
  log("4. the party exists and is found without another signature");

  const prepared = must(
    "prepare",
    await call("prepare", {
      commandId: randomUUID(),
      commands: [
        {
          CreateCommand: {
            templateId: TEMPLATE,
            createArguments: { operator: partyId },
          },
        },
      ],
    }),
  );
  const executed = must("execute", await call("execute", await sign(prepared)));
  check(
    typeof executed.updateId === "string",
    "5. the transaction executed",
    executed,
  );
  log("5. a transaction executed with both hosts confirming");
  log("ALL PASS");
}

main().then(
  () => exit(0),
  (error: unknown) => {
    // The server's codes and messages, and this script's own: no token, key or signature.
    log(`FAILED ${error instanceof Error ? error.message : "(no message)"}`);
    exit(1);
  },
);
