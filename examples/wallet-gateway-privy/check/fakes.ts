/**
 * Stand-ins for the two servers the Gateway calls, on localhost: the SDK's fake Privy API, which checks authorization
 * signatures, and a participant's Ledger JSON API, which checks the Gateway's tokens and every party signature. The
 * ledger answers a prepare with a fixed transaction, not the one the commands describe.
 */
import { createHmac } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";

import {
  buildPreparedTransaction,
  SYNCHRONIZER,
  TEST_PARTICIPANT_UID,
  type TestKey,
} from "../../../test/support/index.js";
import { createFakePrivyApi } from "../../../test/support/privy-api.js";
import { generatedTopology } from "../../../test/support/topology.js";

export const LEDGER_USER = "ledger-api-user";
export const LEDGER_SECRET = "unsafe";

interface Fake {
  readonly url: string;
  readonly close: () => Promise<void>;
}

async function listen(
  handle: (
    request: IncomingMessage,
    body: string,
    response: ServerResponse,
  ) => Promise<void>,
): Promise<Fake> {
  const server: Server = createServer((request, response) => {
    void (async () => {
      let body = "";
      for await (const chunk of request) body += String(chunk);
      try {
        await handle(request, body, response);
      } catch (error) {
        response.writeHead(500).end(String(error));
      }
    })();
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${String(port)}`,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

export async function startFakePrivy(key: TestKey) {
  const api = createFakePrivyApi(key);
  const fake: Fake = await listen(async (request, body, response) => {
    const answer = await api.fetch(`${fake.url}${request.url ?? ""}`, {
      method: request.method ?? "GET",
      headers: request.headers as Record<string, string>,
      ...(body === "" ? {} : { body }),
    });
    response.writeHead(answer.status, { "content-type": "application/json" });
    response.end(await answer.text());
  });
  return { ...fake, api };
}

/** Whether `header` is a bearer token signed with LocalNet's shared secret. */
function isAuthorized(header: string | undefined): boolean {
  const [head, payload, signature] = (header ?? "")
    .replace(/^Bearer /u, "")
    .split(".");
  return (
    signature !== undefined &&
    signature ===
      createHmac("sha256", LEDGER_SECRET)
        .update(`${head ?? ""}.${payload ?? ""}`)
        .digest("base64url")
  );
}

async function verifySignature(key: TestKey, hashHex: string, value: string) {
  const publicKey = await crypto.subtle.importKey(
    "raw",
    Buffer.from(key.publicKeyDer, "base64"),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify(
    { name: "Ed25519" },
    publicKey,
    Buffer.from(value, "base64"),
    Buffer.from(hashHex, "hex"),
  );
}

/** The request fields this participant reads. */
interface LedgerBody {
  readonly rights: unknown;
  readonly partyHint: string;
  readonly multiHashSignatures: Signatures;
  readonly commands: unknown;
  readonly commandId: string;
  readonly actAs: readonly string[];
  readonly hashingSchemeVersion: string;
  readonly preparedTransaction: string;
  readonly partySignatures: {
    readonly signatures: readonly { readonly signatures: Signatures }[];
  };
}

type Signatures = readonly { readonly signature: string }[];

const base64 = (hex: string) => Buffer.from(hex, "hex").toString("base64");
const signatureOf = (signatures: Signatures = []) =>
  signatures[0]?.signature ?? "";

export async function startFakeLedger(key: TestKey) {
  const parties = new Set<string>();
  const submissions: LedgerBody[] = [];
  const executed: string[] = [];
  /** The hashes (hex) this participant handed out to be signed: the last topology's, and each transaction's. */
  let topologyHash = "";
  const transactions = new Map<string, string>();
  /** The party of the last topology. */
  let generated = "";

  const answer = async (route: string, body: LedgerBody): Promise<unknown> => {
    switch (route) {
      case "GET /v2/version":
        return { version: "3.7.0" };
      case "GET /v2/parties/participant-id":
        return { participantId: TEST_PARTICIPANT_UID };
      case "GET /v2/state/connected-synchronizers":
        return {
          connectedSynchronizers: [
            {
              synchronizerAlias: "global",
              synchronizerId: SYNCHRONIZER,
              permission: "PARTICIPANT_PERMISSION_SUBMISSION",
            },
          ],
        };
      case `GET /v2/users/${LEDGER_USER}/rights`:
        return {
          rights: [...parties].map((party) => ({
            kind: { CanActAs: { value: { party } } },
          })),
        };
      case `POST /v2/users/${LEDGER_USER}/rights`:
        return { newlyGrantedRights: body.rights };
      case "POST /v2/parties/external/generate-topology": {
        generated = `${body.partyHint}::${key.fingerprint}`;
        const topology = await generatedTopology({
          partyId: generated,
          publicKeyDer: key.publicKeyDer,
        });
        topologyHash = topology.multiHashHex;
        return {
          partyId: generated,
          publicKeyFingerprint: key.fingerprint,
          topologyTransactions: topology.topologyTransactions,
          multiHash: base64(topologyHash),
        };
      }
      case "POST /v2/parties/external/allocate":
        if (
          !(await verifySignature(
            key,
            topologyHash,
            signatureOf(body.multiHashSignatures),
          ))
        ) {
          throw new Error("Bad topology signature");
        }
        parties.add(generated);
        return { partyId: generated };
      case "POST /v2/interactive-submission/prepare": {
        const [partyId = ""] = body.actAs;
        submissions.push(body);
        const prepared = await buildPreparedTransaction({
          partyId,
          commandId: body.commandId,
          scheme: "HASHING_SCHEME_VERSION_V3",
        });
        transactions.set(
          prepared.preparedTransaction,
          prepared.preparedTransactionHashHex,
        );
        return {
          preparedTransaction: prepared.preparedTransaction,
          preparedTransactionHash: base64(prepared.preparedTransactionHashHex),
          hashingSchemeVersion: prepared.hashingSchemeVersion,
        };
      }
      case "POST /v2/interactive-submission/executeAndWait": {
        const hash = transactions.get(body.preparedTransaction) ?? "";
        const [party] = body.partySignatures.signatures;
        if (
          !(await verifySignature(key, hash, signatureOf(party?.signatures)))
        ) {
          throw new Error("Bad transaction signature");
        }
        executed.push(`1220${hash}`);
        return { updateId: `1220${hash}`, completionOffset: executed.length };
      }
      default: {
        const party = decodeURIComponent(
          route.replace("GET /v2/parties/", ""),
        ).split("?")[0];
        return party !== undefined && parties.has(party)
          ? { partyDetails: [{ party, isLocal: true }] }
          : undefined;
      }
    }
  };

  const fake = await listen(async (request, text, response) => {
    const path = request.url ?? "";
    const body = (text === "" ? {} : JSON.parse(text)) as LedgerBody;
    const known =
      path !== "/v2/version" && !isAuthorized(request.headers.authorization)
        ? { status: 401, value: { error: "Unauthorized" } }
        : {
            status: 200,
            value: await answer(`${request.method ?? "GET"} ${path}`, body),
          };
    response.writeHead(known.value === undefined ? 404 : known.status, {
      "content-type": "application/json",
    });
    response.end(JSON.stringify(known.value ?? { error: "Not found" }));
  });
  return { ...fake, submissions, executed };
}
