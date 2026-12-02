/**
 * The local server's `/api` routes, Fetch API in and out (`index.ts` adapts Node's HTTP server to it; tests call it
 * directly). Shared simulation routes, plus each SDK path's routes mounted as they are: `integrations/node-sdk/server.ts`
 * and `integrations/wallet-sdk/routes.ts`. Neither SDK is imported here.
 */
import {
  isCantonPrivyError,
  toSafeCantonPrivyError,
} from "@fairmint/canton-privy-sdk";

import { createNodeSdkRoutes } from "../integrations/node-sdk/server.js";
import { createWalletSdkRoutes } from "../integrations/wallet-sdk/routes.js";
import { createWalletSdkAppServer } from "../integrations/wallet-sdk/server.js";
import type { SimulationRuntime } from "./runtime.js";
import { SIM_REGISTRY_PROXY_PATH } from "./simulatedNetwork.js";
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
import { SimulationHttpError } from "./simulationService.js";

/** The playground has one user and no sign-in: a real app passes its signed-in user's id. */
export const SIMULATION_SUBJECT = "simulated-user";

export function createLocalApi(
  runtime: SimulationRuntime,
): (request: Request) => Promise<Response> {
  // The node-sdk path's app server: node-sdk's challenger, with a fresh secret per reset so old challenges stop working.
  const nodeSdkRoutes = () =>
    createNodeSdkRoutes({
      secret: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      subject: () => SIMULATION_SUBJECT,
    });
  let nodeSdk = nodeSdkRoutes();
  // The wallet-sdk path's app server: DA's wallet-sdk reads the participant and builds commands; the page submits them.
  const walletSdk = createWalletSdkRoutes(
    createWalletSdkAppServer({
      participantUrl: SIM_PARTICIPANT_URL,
      participantToken: SIM_PARTICIPANT_TOKEN,
      registryUrl: SIM_REGISTRAR_REGISTRY_URL,
      synchronizerId: SIM_SYNCHRONIZER_ID,
      challenges: runtime.challenges,
    }),
  );

  async function route(request: Request): Promise<Response> {
    const method = request.method;
    const url = new URL(request.url);

    const mounted = (await nodeSdk(request)) ?? (await walletSdk(request));
    if (mounted) return mounted;

    if (method === "GET" && url.pathname === "/api/state") {
      return Response.json(runtime.getState());
    }
    if (method === "POST" && url.pathname === "/api/reset") {
      nodeSdk = nodeSdkRoutes();
      return Response.json(runtime.reset());
    }

    // The simulated registry, for the page (node-sdk's wallet calls it from the browser): the network stand-in.
    if (url.pathname.startsWith(`${SIM_REGISTRY_PROXY_PATH}/`)) {
      return handleSimulatedRegistry(
        new Request(
          `${SIM_REGISTRY_URL}${url.pathname.slice(SIM_REGISTRY_PROXY_PATH.length)}${url.search}`,
          method === "GET" || method === "HEAD"
            ? { method }
            : { method, body: JSON.stringify(await readJson(request)) },
        ),
      );
    }

    const body = await readJson(request);
    // The one backend route the browser's fetch client posts to (both CIP-0103 and onboarding ops).
    if (method === "POST" && url.pathname === "/api/canton") {
      const reply = await runtime.handleCanton(body);
      return Response.json(reply.body, { status: reply.status });
    }
    // Simulation-only faucets: the simulated registrar or alice acts, outside CIP-0103 and outside the backend.
    if (method === "POST" && url.pathname === "/api/faucet/mint-offer") {
      return Response.json(
        runtime.faucetMintOffer(
          readString(body, "partyId"),
          readNumber(body, "amount"),
        ),
      );
    }
    if (method === "POST" && url.pathname === "/api/faucet/incoming-transfer") {
      return Response.json(
        runtime.faucetIncomingTransfer(
          readString(body, "partyId"),
          readNumber(body, "amount"),
        ),
      );
    }
    if (method === "POST" && url.pathname === "/api/managed/party") {
      return Response.json(
        await runtime.createManagedParty({
          requestId: readString(body, "requestId"),
          partyHint: readString(body, "partyHint"),
        }),
      );
    }
    if (method === "POST" && url.pathname === "/api/managed/note") {
      return Response.json(
        await runtime.recordManagedNote({
          requestId: readString(body, "requestId"),
          partyId: readString(body, "partyId"),
          note: readString(body, "note"),
        }),
      );
    }
    throw new SimulationHttpError(404, "API route not found.");
  }

  return async (request) => {
    try {
      return noStore(await route(request));
    } catch (error) {
      return noStore(errorResponse(error));
    }
  };
}

function noStore(response: Response): Response {
  response.headers.set("cache-control", "no-store");
  return response;
}

function errorResponse(error: unknown): Response {
  if (error instanceof SimulationHttpError) {
    return Response.json({ error: error.message }, { status: error.status });
  }
  if (isCantonPrivyError(error)) {
    return Response.json(
      { error: error.message, details: toSafeCantonPrivyError(error) },
      { status: error.retryable ? 503 : 400 },
    );
  }
  console.error(error);
  return Response.json(
    { error: "The local simulation server failed unexpectedly." },
    { status: 500 },
  );
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  const text = await request.text();
  if (text === "") return {};
  try {
    const value: unknown = JSON.parse(text);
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
