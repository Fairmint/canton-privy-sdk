import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { extname, resolve, sep } from "node:path";

import {
  isCantonPrivyError,
  toSafeCantonPrivyError,
} from "@fairmint/canton-privy-sdk";
import { createServer as createViteServer, type ViteDevServer } from "vite";

import { verifyNodeSdkOwnership } from "../integrations/node-sdk/server.js";
import {
  createWalletSdkAppServer,
  type WalletSdkAction,
  type WalletSdkOwnershipProof,
} from "../integrations/wallet-sdk/server.js";
import { SimulationRuntime } from "./runtime.js";
import {
  SIM_REGISTRY_PROXY_PATH,
  installSimulatedNetwork,
} from "./simulatedNetwork.js";
import {
  SIM_PARTICIPANT_TOKEN,
  SIM_PARTICIPANT_URL,
} from "./simulatedParticipantApi.js";
import {
  SIM_REGISTRAR_REGISTRY_URL,
  SIM_REGISTRY_URL,
  SIM_SYNCHRONIZER_ID,
  handleSimulatedRegistry,
} from "./simulatedRegistry.js";
import {
  SimulationHttpError,
  decodeSimulationPathname,
} from "./simulationService.js";

const root = process.cwd();
const production = process.argv.includes("--production");
const port = Number.parseInt(process.env.PORT ?? "5173", 10);
const runtime = new SimulationRuntime();
// The simulated participant and registry answer at their fixed URLs (a real app installs nothing).
installSimulatedNetwork(() => runtime.ledger);
// The wallet-sdk path's app server: DA's wallet-sdk reads the participant and builds commands; the page submits them.
const walletSdk = createWalletSdkAppServer({
  participantUrl: SIM_PARTICIPANT_URL,
  participantToken: SIM_PARTICIPANT_TOKEN,
  registryUrl: SIM_REGISTRAR_REGISTRY_URL,
  synchronizerId: SIM_SYNCHRONIZER_ID,
  challenges: runtime.challenges,
});
let vite: ViteDevServer | null = null;

if (!production) {
  vite = await createViteServer({
    root,
    configFile: resolve(root, "vite.config.ts"),
    server: { middlewareMode: true },
    appType: "spa",
  });
}

const server = createServer(async (request, response) => {
  try {
    if (request.url?.startsWith("/api/")) {
      await handleApi(request, response);
      return;
    }
    if (vite) {
      vite.middlewares(request, response, (error: unknown) => {
        if (error) sendError(response, error);
      });
      return;
    }
    await serveBuiltApp(request, response);
  } catch (error) {
    sendError(response, error);
  }
});

server.listen(port, "127.0.0.1", () => {
  process.stdout.write(
    `Local-only Canton + Privy simulation: http://127.0.0.1:${String(port)}\n`,
  );
});

async function handleApi(
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  const method = request.method ?? "GET";
  const url = new URL(request.url ?? "/", "http://localhost");

  if (method === "GET" && url.pathname === "/api/state") {
    sendJson(response, 200, runtime.getState());
    return;
  }
  if (method === "POST" && url.pathname === "/api/reset") {
    await readJson(request);
    sendJson(response, 200, runtime.reset());
    return;
  }

  // The simulated registry, for the page (node-sdk's wallet calls it from the browser): the network stand-in.
  if (url.pathname.startsWith(`${SIM_REGISTRY_PROXY_PATH}/`)) {
    const forwarded = await handleSimulatedRegistry(
      new Request(
        `${SIM_REGISTRY_URL}${url.pathname.slice(SIM_REGISTRY_PROXY_PATH.length)}${url.search}`,
        method === "GET" || method === "HEAD"
          ? { method }
          : { method, body: JSON.stringify(await readJson(request)) },
      ),
    );
    sendJson(response, forwarded.status, await forwarded.json());
    return;
  }

  const body = await readJson(request);
  // The one backend route the browser's fetch client posts to (both CIP-0103 and onboarding ops).
  if (method === "POST" && url.pathname === "/api/canton") {
    const reply = await runtime.handleCanton(body);
    sendJson(response, reply.status, reply.body);
    return;
  }
  // Simulation-only faucets: the simulated registrar or alice acts, outside CIP-0103 and outside the backend.
  if (method === "POST" && url.pathname === "/api/faucet/mint-offer") {
    sendJson(
      response,
      200,
      runtime.faucetMintOffer(
        readString(body, "partyId"),
        readNumber(body, "amount"),
      ),
    );
    return;
  }
  if (method === "POST" && url.pathname === "/api/faucet/incoming-transfer") {
    sendJson(
      response,
      200,
      runtime.faucetIncomingTransfer(
        readString(body, "partyId"),
        readNumber(body, "amount"),
      ),
    );
    return;
  }
  // The ownership challenge both SDK paths sign; each path verifies the proof its own way.
  if (method === "POST" && url.pathname === "/api/ownership/challenge") {
    sendJson(response, 200, {
      challenge: runtime.ownershipChallenge(readString(body, "partyId")),
    });
    return;
  }
  // The node-sdk path: node-sdk's root verifyWalletOwnership (Node only).
  if (method === "POST" && url.pathname === "/api/node-sdk/ownership/verify") {
    sendJson(
      response,
      200,
      verifyNodeSdkOwnership(
        runtime.challenges,
        readString(body, "nonce"),
        body["proof"],
      ),
    );
    return;
  }
  // The wallet-sdk path: reads and command builds with DA's wallet-sdk, and its ownership check.
  if (method === "POST" && url.pathname === "/api/wallet-sdk/state") {
    sendJson(response, 200, await walletSdk.state(readString(body, "partyId")));
    return;
  }
  if (method === "POST" && url.pathname === "/api/wallet-sdk/build") {
    // The page's own party only, in a real app: check the action's parties against the signed-in user here.
    sendJson(
      response,
      200,
      await walletSdk.build(body["action"] as WalletSdkAction),
    );
    return;
  }
  if (
    method === "POST" &&
    url.pathname === "/api/wallet-sdk/ownership/verify"
  ) {
    sendJson(
      response,
      200,
      await walletSdk.verifyOwnership(
        readString(body, "nonce"),
        body["proof"] as WalletSdkOwnershipProof,
      ),
    );
    return;
  }
  if (method === "POST" && url.pathname === "/api/managed/party") {
    sendJson(
      response,
      200,
      await runtime.createManagedParty({
        requestId: readString(body, "requestId"),
        partyHint: readString(body, "partyHint"),
      }),
    );
    return;
  }
  if (method === "POST" && url.pathname === "/api/managed/note") {
    sendJson(
      response,
      200,
      await runtime.recordManagedNote({
        requestId: readString(body, "requestId"),
        partyId: readString(body, "partyId"),
        note: readString(body, "note"),
      }),
    );
    return;
  }

  throw new SimulationHttpError(404, "API route not found.");
}

async function readJson(
  request: IncomingMessage,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += buffer.length;
    if (length > 64 * 1024) {
      throw new SimulationHttpError(413, "The request body is too large.");
    }
    chunks.push(buffer);
  }
  if (chunks.length === 0) return {};
  try {
    const value: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if (!isRecord(value)) throw new Error("Expected an object.");
    return value;
  } catch (cause) {
    throw new SimulationHttpError(
      400,
      cause instanceof Error
        ? `Invalid JSON: ${cause.message}`
        : "Invalid JSON.",
    );
  }
}

function readString(body: Record<string, unknown>, key: string): string {
  const value = body[key];
  if (typeof value !== "string") {
    throw new SimulationHttpError(400, `${key} must be a string.`);
  }
  return value;
}

function readNumber(body: Record<string, unknown>, key: string): number {
  const value = body[key];
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new SimulationHttpError(400, `${key} must be a number.`);
  }
  return value;
}

function sendJson(
  response: ServerResponse,
  status: number,
  value: unknown,
): void {
  if (response.headersSent) return;
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  response.end(JSON.stringify(value));
}

function sendError(response: ServerResponse, error: unknown): void {
  if (response.headersSent) {
    response.end();
    return;
  }
  if (error instanceof SimulationHttpError) {
    sendJson(response, error.status, { error: error.message });
    return;
  }
  if (isCantonPrivyError(error)) {
    sendJson(response, error.retryable ? 503 : 400, {
      error: error.message,
      details: toSafeCantonPrivyError(error),
    });
    return;
  }
  console.error(error);
  sendJson(response, 500, {
    error: "The local simulation server failed unexpectedly.",
  });
}

async function serveBuiltApp(
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  const dist = resolve(root, "dist");
  const pathname = decodeSimulationPathname(request.url);
  const requested = pathname === "/" ? "index.html" : pathname.slice(1);
  let file = resolve(dist, requested);
  if (file !== dist && !file.startsWith(`${dist}${sep}`)) {
    throw new SimulationHttpError(404, "File not found.");
  }
  try {
    const details = await stat(file);
    if (!details.isFile()) throw new Error("Not a file.");
  } catch {
    file = resolve(dist, "index.html");
  }
  response.writeHead(200, {
    "content-type": contentType(extname(file)),
    "cache-control": file.endsWith("index.html")
      ? "no-store"
      : "public, max-age=31536000, immutable",
  });
  createReadStream(file).pipe(response);
}

function contentType(extension: string): string {
  return (
    {
      ".css": "text/css; charset=utf-8",
      ".html": "text/html; charset=utf-8",
      ".js": "text/javascript; charset=utf-8",
      ".json": "application/json; charset=utf-8",
      ".svg": "image/svg+xml",
    }[extension] ?? "application/octet-stream"
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
